// Copyright 2014 beego Author. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beego/beego/v2/server/web/context"
)

func newFlashTestController(r *http.Request) (*Controller, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	ctx := context.NewContext()
	ctx.Reset(w, r)
	c := &Controller{Ctx: ctx, Data: ctx.Input.Data()}
	return c, w
}

func storeFlashCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one flash cookie, got %d", len(cookies))
	}
	return cookies[0]
}

func requestWithCookies(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	return r
}

func setCookieHeader(w *httptest.ResponseRecorder, name string) string {
	for _, header := range w.Header().Values("Set-Cookie") {
		if strings.HasPrefix(header, name+"=") {
			return header
		}
	}
	return ""
}

func setCookieValue(header string) string {
	pair := strings.SplitN(header, ";", 2)[0]
	_, value, _ := strings.Cut(pair, "=")
	return value
}

func TestFlashHeader(t *testing.T) {
	flash := NewFlash()
	flash.Notice("TestFlashString")
	c, w := newFlashTestController(httptest.NewRequest(http.MethodGet, "/", nil))
	flash.Store(c)

	cookie := storeFlashCookie(t, w)
	if !strings.HasPrefix(cookie.Name, BConfig.WebConfig.FlashName+"_") {
		t.Fatalf("unexpected flash cookie name %q", cookie.Name)
	}

	message, ok := decodeFlashValue(cookie.Value)
	if !ok || message.key != "notice" || message.value != "TestFlashString" {
		t.Fatalf("unable to decode flash message from %q", cookie.Value)
	}
}

func TestFlashConcurrentStoreDoesNotOverwrite(t *testing.T) {
	messages := []string{"已保存 A", "已保存 B"}
	cookies := make([]*http.Cookie, 0, len(messages))
	for _, message := range messages {
		flash := NewFlash()
		flash.Data["notice"] = message
		c, w := newFlashTestController(httptest.NewRequest(http.MethodGet, "/", nil))
		flash.Store(c)
		cookies = append(cookies, storeFlashCookie(t, w))
	}

	if cookies[0].Name == cookies[1].Name {
		t.Fatalf("concurrent flash messages used the same cookie name %q", cookies[0].Name)
	}

	for i, cookie := range cookies {
		c, _ := newFlashTestController(requestWithCookies(cookie))
		flash := ReadFromRequest(c)
		if flash.Data["notice"] != messages[i] {
			t.Fatalf("flash message from %q was lost: %#v", cookie.Name, flash.Data)
		}
	}

	c, w := newFlashTestController(requestWithCookies(cookies...))
	flash := ReadFromRequest(c)
	if len(flash.Data) != 1 {
		t.Fatalf("expected the combined flash data to keep one key, got %#v", flash.Data)
	}
	for _, cookie := range cookies {
		if header := setCookieHeader(w, cookie.Name); header == "" {
			t.Fatalf("combined flash cookie %q was not withdrawn", cookie.Name)
		}
	}
}

func TestFlashLegacyFormatAndMalformedBlocks(t *testing.T) {
	validBlock := "\x00notice\x23" + BConfig.WebConfig.FlashSeparator + "\x23Hello\x00"
	malformedBlock := "\x00broken-block\x00"
	legacyValue := url.QueryEscape(validBlock + malformedBlock)

	c, w := newFlashTestController(requestWithCookies(&http.Cookie{
		Name:  BConfig.WebConfig.FlashName,
		Value: legacyValue,
	}))
	flash := ReadFromRequest(c)
	if flash.Data["notice"] != "Hello" {
		t.Fatalf("legacy flash message was not read: %#v", flash.Data)
	}

	rewritten := setCookieHeader(w, BConfig.WebConfig.FlashName)
	if rewritten == "" {
		t.Fatal("legacy flash cookie was not rewritten to keep malformed blocks")
	}
	decodedRewritten, err := url.QueryUnescape(setCookieValue(rewritten))
	if err != nil {
		t.Fatalf("unable to decode rewritten legacy cookie: %v", err)
	}
	if !strings.Contains(decodedRewritten, "broken-block") {
		t.Fatalf("malformed block was dropped: %q", decodedRewritten)
	}
	if strings.Contains(decodedRewritten, "Hello") {
		t.Fatalf("consumed legacy message was written back: %q", decodedRewritten)
	}

	rewrittenCookie := &http.Cookie{
		Name:  BConfig.WebConfig.FlashName,
		Value: setCookieValue(rewritten),
	}
	nextController, nextResponse := newFlashTestController(requestWithCookies(rewrittenCookie))
	nextFlash := ReadFromRequest(nextController)
	if len(nextFlash.Data) != 0 {
		t.Fatalf("legacy flash message was read twice: %#v", nextFlash.Data)
	}
	if header := setCookieHeader(nextResponse, BConfig.WebConfig.FlashName); header != "" {
		t.Fatalf("malformed block was deleted or consumed: %q", header)
	}
}

func TestFlashExpiredMessagesAreCleaned(t *testing.T) {
	now := time.Now()
	expired := &http.Cookie{
		Name:  flashCookieName("expired"),
		Value: encodeFlashValue("expired", "notice", "stale", now.Add(-time.Minute).Unix()),
	}
	fresh := &http.Cookie{
		Name:  flashCookieName("fresh"),
		Value: encodeFlashValue("fresh", "notice", "fresh", now.Add(time.Minute).Unix()),
	}

	c, w := newFlashTestController(requestWithCookies(expired, fresh))
	flash := ReadFromRequest(c)
	if flash.Data["notice"] != "fresh" {
		t.Fatalf("fresh flash message was lost: %#v", flash.Data)
	}
	if strings.Contains(flash.Data["notice"], "stale") {
		t.Fatalf("expired flash message was returned: %#v", flash.Data)
	}

	if header := setCookieHeader(w, expired.Name); header == "" {
		t.Fatalf("expired flash cookie %q was not cleaned", expired.Name)
	}
}

func TestFlashReadDoesNotDeleteUnseenCookie(t *testing.T) {
	seen := &http.Cookie{
		Name:  flashCookieName("seen"),
		Value: encodeFlashValue("seen", "notice", "seen", 0),
	}
	unseenName := flashCookieName("unseen")

	c, w := newFlashTestController(requestWithCookies(seen))
	// Simulate another response writing a flash message after this request
	// started. ReadFromRequest must not touch cookies it did not receive.
	c.Ctx.SetCookie(unseenName, encodeFlashValue("unseen", "notice", "unseen", 0), 0, "/")
	flash := ReadFromRequest(c)
	if flash.Data["notice"] != "seen" {
		t.Fatalf("seen flash message was not read: %#v", flash.Data)
	}

	if header := setCookieHeader(w, seen.Name); header == "" {
		t.Fatalf("seen flash cookie %q was not withdrawn", seen.Name)
	}
	header := setCookieHeader(w, unseenName)
	if header == "" {
		t.Fatalf("unseen flash cookie %q was removed from the response", unseenName)
	}
	if strings.Contains(header, "Max-Age=0") {
		t.Fatalf("unseen flash cookie %q was mistakenly deleted: %q", unseenName, header)
	}
}

func TestFlashReadThenStoreDoesNotRestoreConsumedMessage(t *testing.T) {
	original := NewFlash()
	original.Notice("saved")
	writer, writerResponse := newFlashTestController(httptest.NewRequest(http.MethodGet, "/", nil))
	original.Store(writer)
	originalCookie := storeFlashCookie(t, writerResponse)

	reader, _ := newFlashTestController(requestWithCookies(originalCookie))
	flash := ReadFromRequest(reader)
	// ReadFromRequest has already withdrawn the message. Storing the same
	// FlashData again must not write the consumed message back.
	storeController, storeResponse := newFlashTestController(httptest.NewRequest(http.MethodGet, "/", nil))
	flash.Store(storeController)
	if cookies := storeResponse.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("consumed flash message was stored again: %#v", cookies)
	}

	// A message explicitly added after reading is still stored.
	flash.Notice("new")
	newController, newResponse := newFlashTestController(httptest.NewRequest(http.MethodGet, "/", nil))
	flash.Store(newController)
	cookie := storeFlashCookie(t, newResponse)
	if message, ok := decodeFlashValue(cookie.Value); !ok || message.value != "new" {
		t.Fatalf("new flash message was not stored: %#v", message)
	}
}
