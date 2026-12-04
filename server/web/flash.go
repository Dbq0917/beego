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
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	flashCookieVersion        = "1"
	flashCookieValueSeparator = "|"
	flashCookieIDBytes        = 8
)

var flashTimeNow = time.Now

// FlashData is a tools to maintain data when using across request.
type FlashData struct {
	Data map[string]string

	// loaded is the snapshot of the flash data read from the request. Store only
	// writes back keys which were added or changed after that snapshot, so a
	// message consumed by ReadFromRequest will not be flashed for a second time.
	loaded map[string]string
	dirty  map[string]bool
}

// NewFlash return a new empty FlashData struct.
func NewFlash() *FlashData {
	return &FlashData{
		Data:  make(map[string]string),
		dirty: make(map[string]bool),
	}
}

// Set message to flash
func (fd *FlashData) Set(key string, msg string, args ...interface{}) {
	if len(args) == 0 {
		fd.set(key, msg)
	} else {
		fd.set(key, fmt.Sprintf(msg, args...))
	}
}

func (fd *FlashData) set(key, value string) {
	if fd.Data == nil {
		fd.Data = make(map[string]string)
	}
	if fd.dirty == nil {
		fd.dirty = make(map[string]bool)
	}
	fd.Data[key] = value
	fd.dirty[key] = true
}

// Success writes success message to flash.
func (fd *FlashData) Success(msg string, args ...interface{}) {
	if len(args) == 0 {
		fd.set("success", msg)
	} else {
		fd.set("success", fmt.Sprintf(msg, args...))
	}
}

// Notice writes notice message to flash.
func (fd *FlashData) Notice(msg string, args ...interface{}) {
	if len(args) == 0 {
		fd.set("notice", msg)
	} else {
		fd.set("notice", fmt.Sprintf(msg, args...))
	}
}

// Warning writes warning message to flash.
func (fd *FlashData) Warning(msg string, args ...interface{}) {
	if len(args) == 0 {
		fd.set("warning", msg)
	} else {
		fd.set("warning", fmt.Sprintf(msg, args...))
	}
}

// Error writes error message to flash.
func (fd *FlashData) Error(msg string, args ...interface{}) {
	if len(args) == 0 {
		fd.set("error", msg)
	} else {
		fd.set("error", fmt.Sprintf(msg, args...))
	}
}

// Store does the saving operation of flash data.
// Every message gets its own cookie. The cookie name contains a unique id so
// responses from different requests do not overwrite each other.
func (fd *FlashData) Store(c *Controller) {
	c.Data["flash"] = fd.Data
	now := flashTimeNow()
	expire := BConfig.WebConfig.FlashExpire
	for key, value := range fd.Data {
		if fd.loaded != nil && !fd.dirty[key] {
			if loaded, ok := fd.loaded[key]; ok && loaded == value {
				continue
			}
		}

		id := newFlashCookieID()
		var expires int64
		maxAge := 0
		if expire > 0 {
			expires = now.Add(time.Duration(expire) * time.Second).Unix()
			maxAge = expire
		}
		c.Ctx.SetCookie(flashCookieName(id), encodeFlashValue(id, key, value, expires), maxAge, "/")
	}
}

// ReadFromRequest parsed flash data from encoded values in cookie.
func ReadFromRequest(c *Controller) *FlashData {
	flash := NewFlash()
	now := flashTimeNow()
	legacyName := BConfig.WebConfig.FlashName
	prefix := flashCookieNamePrefix()

	for _, cookie := range c.Ctx.Request.Cookies() {
		switch {
		case cookie.Name == legacyName:
			readLegacyFlashCookie(c, flash, cookie)
		case strings.HasPrefix(cookie.Name, prefix):
			readFlashCookie(c, flash, cookie, now)
		}
	}

	flash.loaded = make(map[string]string, len(flash.Data))
	for key, value := range flash.Data {
		flash.loaded[key] = value
	}
	c.Data["flash"] = flash.Data
	return flash
}

func readFlashCookie(c *Controller, flash *FlashData, cookie *http.Cookie, now time.Time) {
	message, ok := decodeFlashValue(cookie.Value)
	if !ok {
		// Keep malformed cookies untouched so a later request can still
		// inspect or migrate them.
		return
	}

	if message.expires > 0 && message.expires <= now.Unix() {
		c.Ctx.SetCookie(cookie.Name, "", -1, "/")
		return
	}

	flash.Data[message.key] = message.value
	c.Ctx.SetCookie(cookie.Name, "", -1, "/")
}

func readLegacyFlashCookie(c *Controller, flash *FlashData, cookie *http.Cookie) {
	value := cookie.Value
	if decoded, err := url.QueryUnescape(value); err == nil {
		value = decoded
	}

	blocks := strings.Split(value, "\x00")
	remaining := make([]string, 0, len(blocks))
	consumed := false
	for _, block := range blocks {
		if block == "" {
			continue
		}
		key, message, ok := splitLegacyFlashBlock(block)
		if !ok {
			remaining = append(remaining, block)
			continue
		}
		flash.Data[key] = message
		consumed = true
	}

	if !consumed {
		return
	}

	if len(remaining) == 0 {
		c.Ctx.SetCookie(BConfig.WebConfig.FlashName, "", -1, "/")
		return
	}

	var valueBuilder strings.Builder
	for _, block := range remaining {
		valueBuilder.WriteString("\x00")
		valueBuilder.WriteString(block)
		valueBuilder.WriteString("\x00")
	}
	c.Ctx.SetCookie(BConfig.WebConfig.FlashName, url.QueryEscape(valueBuilder.String()), 0, "/")
}

func splitLegacyFlashBlock(block string) (string, string, bool) {
	parts := strings.Split(block, "\x23"+BConfig.WebConfig.FlashSeparator+"\x23")
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func flashCookieNamePrefix() string {
	return BConfig.WebConfig.FlashName + "_"
}

func flashCookieName(id string) string {
	return flashCookieNamePrefix() + id
}

func newFlashCookieID() string {
	b := make([]byte, flashCookieIDBytes)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(flashTimeNow().UnixNano(), 10)
	}
	return hex.EncodeToString(b)
}

func encodeFlashValue(id, key, value string, expires int64) string {
	payload := strings.Join([]string{
		flashCookieVersion,
		id,
		strconv.FormatInt(expires, 10),
		url.QueryEscape(key),
		url.QueryEscape(value),
	}, flashCookieValueSeparator)
	return url.QueryEscape(payload)
}

type flashMessage struct {
	key     string
	value   string
	expires int64
}

func decodeFlashValue(value string) (flashMessage, bool) {
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return flashMessage{}, false
	}

	parts := strings.SplitN(decoded, flashCookieValueSeparator, 5)
	if len(parts) != 5 || parts[0] != flashCookieVersion {
		return flashMessage{}, false
	}

	expires, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return flashMessage{}, false
	}
	key, err := url.QueryUnescape(parts[3])
	if err != nil {
		return flashMessage{}, false
	}
	message, err := url.QueryUnescape(parts[4])
	if err != nil {
		return flashMessage{}, false
	}

	return flashMessage{
		key:     key,
		value:   message,
		expires: expires,
	}, true
}
