package controller

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"

	"github.com/gin-gonic/gin"
)

// 论坛 SSO 桥接:校验主站登录态后,在 Flarum 侧确保存在同名用户,
// 换取 remember token 写入同域 cookie,再跳转到论坛。
//
// 依赖环境变量:
//   FORUM_INTERNAL_URL  Flarum 容器内部地址(默认 http://flarum:8000)
//   FORUM_PUBLIC_PATH   论坛对外路径前缀(默认 /forum)
//   FORUM_MASTER_KEY    Flarum master API key(flarum_api_keys 表中的 key)

const forumRememberCookie = "flarum_remember"

func forumInternalURL() string {
	if v := os.Getenv("FORUM_INTERNAL_URL"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "http://flarum:8000"
}

func forumPublicPath() string {
	if v := os.Getenv("FORUM_PUBLIC_PATH"); v != "" {
		return v
	}
	return "/forum"
}

// forumUserPassword 为每个主站用户确定性派生一个 Flarum 密码,
// 不需要额外存储;仅服务端可计算(依赖 CRYPTO_SECRET)。
func forumUserPassword(userId int) string {
	h := hmac.New(sha256.New, []byte(common.CryptoSecret))
	h.Write([]byte(fmt.Sprintf("flarum-sso:%d", userId)))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

func forumHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

type forumTokenResponse struct {
	Token  string `json:"token"`
	UserId any    `json:"userId"`
}

// forumRequestToken 用用户名+派生密码换取 remember token。
func forumRequestToken(username, password string) (string, int, error) {
	payload, _ := json.Marshal(map[string]any{
		"identification": username,
		"password":       password,
		"remember":       1,
	})
	resp, err := forumHTTPClient().Post(
		forumInternalURL()+"/api/token", "application/json", bytes.NewReader(payload))
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, nil
	}
	var tr forumTokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.Token == "" {
		return "", resp.StatusCode, fmt.Errorf("论坛 token 响应解析失败")
	}
	return tr.Token, resp.StatusCode, nil
}

func forumMasterRequest(method, path string, body any) (*http.Response, error) {
	masterKey := os.Getenv("FORUM_MASTER_KEY")
	if masterKey == "" {
		return nil, fmt.Errorf("FORUM_MASTER_KEY 未配置")
	}
	var reader io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, forumInternalURL()+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Token "+masterKey+"; userId=1")
	req.Header.Set("Content-Type", "application/json")
	return forumHTTPClient().Do(req)
}

// forumEnsureUser 确保论坛存在该用户且密码为派生密码。
func forumEnsureUser(username, email string, userId int) error {
	password := forumUserPassword(userId)
	if email == "" {
		email = fmt.Sprintf("%s@users.rick-api.local", username)
	}
	// 先尝试创建
	resp, err := forumMasterRequest(http.MethodPost, "/api/users", map[string]any{
		"data": map[string]any{
			"type": "users",
			"attributes": map[string]any{
				"username":         username,
				"email":            email,
				"password":         password,
				"isEmailConfirmed": true,
			},
		},
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusCreated {
		return nil
	}
	// 已存在(422):找到论坛用户并重置为派生密码
	if resp.StatusCode == http.StatusUnprocessableEntity {
		fid, err := forumFindUserId(username)
		if err != nil {
			return err
		}
		patch, err := forumMasterRequest(http.MethodPatch, fmt.Sprintf("/api/users/%d", fid), map[string]any{
			"data": map[string]any{
				"type": "users",
				"id":   fmt.Sprintf("%d", fid),
				"attributes": map[string]any{
					"password": password,
				},
			},
		})
		if err != nil {
			return err
		}
		defer patch.Body.Close()
		if patch.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(patch.Body)
			return fmt.Errorf("重置论坛用户密码失败(%d): %s", patch.StatusCode, string(b))
		}
		return nil
	}
	b, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("创建论坛用户失败(%d): %s", resp.StatusCode, string(b))
}

type forumUserList struct {
	Data []struct {
		Id         string `json:"id"`
		Attributes struct {
			Username string `json:"username"`
		} `json:"attributes"`
	} `json:"data"`
}

func forumFindUserId(username string) (int, error) {
	resp, err := forumMasterRequest(http.MethodGet,
		"/api/users?filter%5Bq%5D="+url.QueryEscape(username), nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var list forumUserList
	if err := json.Unmarshal(body, &list); err != nil {
		return 0, err
	}
	for _, u := range list.Data {
		if strings.EqualFold(u.Attributes.Username, username) {
			var id int
			if _, err := fmt.Sscanf(u.Id, "%d", &id); err == nil {
				return id, nil
			}
		}
	}
	return 0, fmt.Errorf("未在论坛中找到用户 %s", username)
}

// ForumSSO GET /api/forum/sso — 浏览器整页跳转入口,基于会话鉴权
func ForumSSO(c *gin.Context) {
	userId := c.GetInt("id")
	if userId <= 0 {
		// 未登录:引导到主站登录页
		c.Redirect(http.StatusFound, "/sign-in")
		return
	}
	user, err := model.GetUserById(userId, false)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "用户不存在"})
		return
	}
	if user.Status != common.UserStatusEnabled {
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "用户已被禁用"})
		return
	}

	password := forumUserPassword(userId)
	token, status, err := forumRequestToken(user.Username, password)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"success": false, "message": "论坛服务不可达: " + err.Error()})
		return
	}
	if token == "" && status == http.StatusUnauthorized {
		// 用户不存在或密码不同步:确保用户存在后重试
		if err := forumEnsureUser(user.Username, user.Email, userId); err != nil {
			c.JSON(http.StatusOK, gin.H{"success": false, "message": "同步论坛账号失败: " + err.Error()})
			return
		}
		token, _, err = forumRequestToken(user.Username, password)
		if err != nil || token == "" {
			c.JSON(http.StatusOK, gin.H{"success": false, "message": "论坛登录失败"})
			return
		}
	}
	if token == "" {
		c.JSON(http.StatusOK, gin.H{"success": false, "message": fmt.Sprintf("论坛登录失败(%d)", status)})
		return
	}

	// 同域部署,直接种 remember cookie(有效期约 5 年,与 Flarum 默认一致)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(forumRememberCookie, token, 5*365*24*3600, "/", "", false, true)
	c.Redirect(http.StatusFound, forumPublicPath()+"/")
}

// ForumSSOLogout GET /api/forum/sso/logout — 清除论坛登录态后跳回主站
func ForumSSOLogout(c *gin.Context) {
	c.SetCookie(forumRememberCookie, "", -1, "/", "", false, true)
	c.Redirect(http.StatusFound, "/")
}
