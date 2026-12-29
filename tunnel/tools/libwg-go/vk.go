/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// VKCredentials stores VK API client credentials
type VKCredentials struct {
	ClientID     string
	ClientSecret string
}

// Predefined list of VK credentials (tried in order until success)
var vkCredentialsList = []VKCredentials{
	{ClientID: "6287487", ClientSecret: "QbYic1K3lEV5kTGiqlq2"}, // VK_WEB_APP_ID
}

// vkDelayRandom sleeps for a random duration between minMs and maxMs to avoid bot detection
func vkDelayRandom(minMs, maxMs int) {
	ms := minMs + rand.Intn(maxMs-minMs+1)
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

// fetchVkCreds performs the actual VK/OK API calls to fetch credentials
func fetchVkCreds(ctx context.Context, link string) (string, string, string, error) {
	var lastErr error

	// Try each credentials pair until success
	for _, creds := range vkCredentialsList {
		user, pass, addr, err := getTokenChain(ctx, link, creds)

		if err == nil {
			return user, pass, addr, nil
		}

		lastErr = err

		// Check if it's a rate limit error - wait and try next credentials
		if strings.Contains(err.Error(), "error_code:29") || strings.Contains(err.Error(), "Rate limit") {
			turnLog("[VK Auth] Rate limit detected, trying next credentials...")
		}
	}

	return "", "", "", fmt.Errorf("all VK credentials failed: %w", lastErr)
}

// getTokenChain performs the VK/OK API token chain with given credentials
func getTokenChain(ctx context.Context, link string, creds VKCredentials) (string, string, string, error) {

	// Share connections during a single sign-in. Keep the hostname in the URL
	// for TLS verification and use the VPN-protected dialer for DNS results.
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: protectControl}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ip, err := hostCache.Resolve(ctx, host)
				if err != nil {
					return nil, fmt.Errorf("DNS resolution failed for %s: %w", host, err)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
			},
		},
	}
	defer client.CloseIdleConnections()

	doRequest := func(data string, requestURL string) (resp map[string]interface{}, err error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewBufferString(data))
		if err != nil {
			return nil, err
		}

		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Origin", "https://vk.ru")
		req.Header.Set("Referer", "https://vk.ru/")
		req.Header.Set("sec-ch-ua-platform", `"Windows"`)
		req.Header.Set("sec-ch-ua", `"Chromium";v="146", "Not-A.Brand";v="24", "Google Chrome";v="146"`)
		req.Header.Set("sec-ch-ua-mobile", "?0")
		req.Header.Set("Sec-Fetch-Site", "same-site")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("DNT", "1")
		req.Header.Set("Priority", "u=1, i")

		httpResp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer httpResp.Body.Close()
		body, err := io.ReadAll(httpResp.Body)
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("%s: HTTP %d, invalid JSON", req.URL.Path, httpResp.StatusCode)
		}
		if errMsg, ok := resp["error"].(map[string]interface{}); ok {
			return resp, vkAPIError(req.URL.Path, errMsg)
		}
		if httpResp.StatusCode/100 != 2 {
			return nil, fmt.Errorf("%s: HTTP %d", req.URL.Path, httpResp.StatusCode)
		}
		return resp, nil
	}

	data := fmt.Sprintf("client_id=%s&token_type=messages&client_secret=%s&version=1&app_id=%s", creds.ClientID, creds.ClientSecret, creds.ClientID)
	resp, err := doRequest(data, "https://login.vk.ru/?act=get_anonym_token")
	if err != nil {
		turnLog("[VK Auth] Token 1 request failed: %v", err)
		return "", "", "", err
	}
	dataRaw, ok := resp["data"]
	if !ok {
		return "", "", "", fmt.Errorf("invalid response structure for token1: 'data' not found")
	}
	dataMap, ok := dataRaw.(map[string]interface{})
	if !ok || dataMap == nil {
		return "", "", "", fmt.Errorf("invalid response structure for token1")
	}
	token1Raw, ok := dataMap["access_token"]
	if !ok {
		return "", "", "", fmt.Errorf("token1 not found in response")
	}
	token1, ok := token1Raw.(string)
	if !ok {
		return "", "", "", fmt.Errorf("token1 is not a string")
	}
	turnLog("[VK Auth] Token 1 (anonym_token) received")

	vkDelayRandom(100, 200)

	data = fmt.Sprintf("vk_join_link=https://vk.ru/call/join/%s&fields=photo_200&access_token=%s", url.QueryEscape(link), url.QueryEscape(token1))
	resp, err = doRequest(data, "https://api.vk.ru/method/calls.getCallPreview?v=5.275&client_id="+creds.ClientID)
	if err != nil {
		turnLog("[VK Auth] getCallPreview request failed: %v", err)
	} else {
		turnLog("[VK Auth] getCallPreview completed (optional)")
	}

	vkDelayRandom(500, 1000)

	form := vkJoinForm(link, token1)
	urlAddr := fmt.Sprintf("https://api.vk.ru/method/calls.getAnonymousToken?v=5.275&client_id=%s", creds.ClientID)
	resp, err = doRequest(form.Encode(), urlAddr)
	if errMsg, ok := resp["error"].(map[string]interface{}); ok {
		captchaErr := ParseVkCaptchaError(errMsg)
		if captchaErr != nil && captchaErr.IsCaptchaError() {
			turnLog("[VK Auth] Token 2: Captcha detected, solving...")
			successToken, solveErr := solveVkCaptcha(ctx, captchaErr)
			if solveErr != nil {
				return "", "", "", fmt.Errorf("captcha solving failed: %w", solveErr)
			}
			turnLog("[VK Auth] Token 2: Retrying with captcha solution...")
			form.Set("captcha_key", "")
			form.Set("captcha_sid", captchaErr.CaptchaSid)
			form.Set("is_sound_captcha", "0")
			form.Set("success_token", successToken)
			form.Set("captcha_ts", captchaErr.CaptchaTs)
			form.Set("captcha_attempt", captchaErr.CaptchaAttempt)
			resp, err = doRequest(form.Encode(), urlAddr)
			if err != nil {
				return "", "", "", err
			}
		} else {
			return "", "", "", vkAPIError("calls.getAnonymousToken", errMsg)
		}
	} else if err != nil {
		return "", "", "", err
	}
	responseRaw, ok := resp["response"]
	if !ok {
		return "", "", "", fmt.Errorf("invalid response structure for token2: 'response' not found")
	}
	responseMap, ok := responseRaw.(map[string]interface{})
	if !ok || responseMap == nil {
		return "", "", "", fmt.Errorf("invalid response structure for token2")
	}
	token2Raw, ok := responseMap["token"]
	if !ok {
		return "", "", "", fmt.Errorf("token2 not found in response")
	}
	token2, ok := token2Raw.(string)
	if !ok {
		return "", "", "", fmt.Errorf("token2 is not a string")
	}
	turnLog("[VK Auth] Token 2 (messages token) received")

	vkDelayRandom(100, 200)

	sessionData := fmt.Sprintf(`{"version":2,"device_id":"%s","client_version":1.1,"client_type":"SDK_JS"}`, uuid.New())
	data = fmt.Sprintf("session_data=%s&method=auth.anonymLogin&format=JSON&application_key=CGMMEJLGDIHBABABA", url.QueryEscape(sessionData))
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", "", err
	}
	if errMsg, ok := resp["error"].(string); ok && errMsg != "" {
		return "", "", "", fmt.Errorf("Token 3 API error: %s", errMsg)
	}
	token3Raw, ok := resp["session_key"]
	if !ok {
		return "", "", "", fmt.Errorf("token3 not found in response")
	}
	token3, ok := token3Raw.(string)
	if !ok {
		return "", "", "", fmt.Errorf("token3 is not a string")
	}
	turnLog("[VK Auth] Token 3 (session_key) received")

	vkDelayRandom(100, 200)

	data = fmt.Sprintf("joinLink=%s&isVideo=false&protocolVersion=5&capabilities=2F7F&anonymToken=%s&method=vchat.joinConversationByLink&format=JSON&application_key=CGMMEJLGDIHBABABA&session_key=%s", url.QueryEscape(link), url.QueryEscape(token2), url.QueryEscape(token3))
	resp, err = doRequest(data, "https://calls.okcdn.ru/fb.do")
	if err != nil {
		return "", "", "", err
	}
	if errMsg, ok := resp["error"].(string); ok && errMsg != "" {
		return "", "", "", fmt.Errorf("Token 4 API error: %s", errMsg)
	}

	tsRaw, ok := resp["turn_server"]
	if !ok {
		return "", "", "", fmt.Errorf("turn_server not found in response")
	}
	ts, ok := tsRaw.(map[string]interface{})
	if !ok || ts == nil {
		return "", "", "", fmt.Errorf("invalid turn_server type")
	}
	urlsRaw, ok := ts["urls"]
	if !ok {
		return "", "", "", fmt.Errorf("urls not found in turn_server")
	}
	urls, ok := urlsRaw.([]interface{})
	if !ok || len(urls) == 0 {
		return "", "", "", fmt.Errorf("invalid urls in turn_server")
	}
	urlStr, ok := urls[0].(string)
	if !ok {
		return "", "", "", fmt.Errorf("invalid url type in turn_server")
	}
	address := strings.TrimPrefix(strings.TrimPrefix(strings.Split(urlStr, "?")[0], "turn:"), "turns:")

	host, port, err := net.SplitHostPort(address)
	if err == nil {
		if ip := net.ParseIP(host); ip == nil {
			resolvedIP, err := hostCache.Resolve(ctx, host)
			if err != nil {
				turnLog("[TURN DNS] Warning: failed to resolve TURN server %s: %v", host, err)
			} else {
				address = net.JoinHostPort(resolvedIP, port)
				turnLog("[TURN DNS] Resolved TURN server %s -> %s", host, resolvedIP)
			}
		}
	}

	usernameRaw, ok := ts["username"]
	if !ok {
		return "", "", "", fmt.Errorf("username not found in turn_server")
	}
	username, ok := usernameRaw.(string)
	if !ok || username == "" {
		return "", "", "", fmt.Errorf("username not found in turn_server")
	}
	credentialRaw, ok := ts["credential"]
	if !ok {
		return "", "", "", fmt.Errorf("credential not found in turn_server")
	}
	credential, ok := credentialRaw.(string)
	if !ok || credential == "" {
		return "", "", "", fmt.Errorf("credential not found in turn_server")
	}

	turnLog("[VK Auth] TURN credentials received")
	vkDelayRandom(5000, 5000)

	return username, credential, address, nil
}
