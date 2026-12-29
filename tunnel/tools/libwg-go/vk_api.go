package main

import (
	"fmt"
	"net/url"
)

func vkJoinForm(link, token string) url.Values {
	return url.Values{
		"vk_join_link": {"https://vk.com/call/join/" + link},
		"name":         {"WGTurn2"},
		"access_token": {token},
	}
}

// VK errors may contain the entire request, including tokens and the call URL.
func vkAPIError(method string, response map[string]any) error {
	code, ok := response["error_code"].(float64)
	if !ok {
		return fmt.Errorf("%s: VK error without a numeric code", method)
	}
	return fmt.Errorf("%s: error_code:%d", method, int(code))
}
