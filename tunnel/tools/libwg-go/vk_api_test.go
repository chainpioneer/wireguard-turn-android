package main

import (
	"net/url"
	"testing"
)

func TestJoinForm(t *testing.T) {
	form := vkJoinForm("test-link", "test+token&=")
	form.Set("success_token", "result+/=")
	got, err := url.ParseQuery(form.Encode())
	if err != nil || got.Get("vk_join_link") != "https://vk.com/call/join/test-link" ||
		got.Get("access_token") != "test+token&=" || got.Get("success_token") != "result+/=" {
		t.Fatal("join form failed to round-trip")
	}
}

func TestVKErrorDoesNotExposeTokens(t *testing.T) {
	err := vkAPIError("calls.getAnonymousToken", map[string]any{
		"error_code": float64(14), "redirect_uri": "private", "request_params": "private",
	})
	if err.Error() != "calls.getAnonymousToken: error_code:14" {
		t.Fatal("unexpected error format")
	}
}
