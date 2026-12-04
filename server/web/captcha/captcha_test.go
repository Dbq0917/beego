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

package captcha

import (
	"context"
	"strconv"
	"sync"
	"testing"
	"time"
)

// memoryStorage is a thread-safe in-memory Storage for tests.
type memoryStorage struct {
	mu    sync.Mutex
	items map[string]interface{}
}

func newMemoryStorage() *memoryStorage {
	return &memoryStorage{items: make(map[string]interface{})}
}

func (s *memoryStorage) Get(ctx context.Context, key string) (interface{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	val, ok := s.items[key]
	if !ok {
		return nil, nil
	}
	return val, nil
}

func (s *memoryStorage) Put(ctx context.Context, key string, val interface{}, timeout time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[key] = val
	return nil
}

func (s *memoryStorage) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, key)
	return nil
}

func newTestCaptcha(store Storage) *Captcha {
	cpt := NewCaptcha("", store)
	cpt.Expiration = time.Minute
	cpt.gate = newTicketGate(time.Minute)
	return cpt
}

func digitsString(chars []byte) string {
	out := ""
	for _, ch := range chars {
		out += strconv.Itoa(int(ch))
	}
	return out
}

func (c *Captcha) storedTicket(t *testing.T, id string) *ticket {
	t.Helper()
	val, err := c.store.Get(context.Background(), c.key(id))
	if err != nil || val == nil {
		return nil
	}
	tk, _, ok := decodeTicket(val)
	if !ok {
		t.Fatalf("stored value is not a recognizable ticket: %#v", val)
	}
	return tk
}

func TestVerifyConsumesTicketOnce(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	answer := digitsString(cpt.storedTicket(t, id).chars)

	if !cpt.Verify(id, answer) {
		t.Fatal("first verification should succeed")
	}
	if cpt.Verify(id, answer) {
		t.Fatal("second verification with the same ticket must fail")
	}
	if _, err := store.Get(context.Background(), cpt.key(id)); err != nil {
		t.Fatalf("ticket should have been deleted: %v", err)
	}
}

func TestVerifyConcurrentSingleUse(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	answer := digitsString(cpt.storedTicket(t, id).chars)

	const goroutines = 32
	var wg sync.WaitGroup
	results := make(chan bool, goroutines)
	start := make(chan struct{})
	wg.Add(goroutines)
	for i := 0; i < goroutines; i++ {
		go func() {
			defer wg.Done()
			<-start
			results <- cpt.Verify(id, answer)
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful verification, got %d", successes)
	}
}

func TestWrongGuessKeepsTicketUntilLimit(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	tk := cpt.storedTicket(t, id)
	answer := digitsString(tk.chars)
	wrong := digitsString(append(append([]byte{}, tk.chars[:5]...), (tk.chars[5]+1)%10))

	for attempt := 1; attempt < defaultChallengeFails; attempt++ {
		if cpt.Verify(id, wrong) {
			t.Fatalf("attempt %d should not succeed", attempt)
		}
		current := cpt.storedTicket(t, id)
		if current == nil {
			t.Fatalf("ticket must survive wrong attempt %d", attempt)
		}
		if current.failCount != attempt {
			t.Fatalf("expected fail count %d, got %d", attempt, current.failCount)
		}
	}

	if !cpt.Verify(id, answer) {
		t.Fatal("correct answer before the error limit must still pass")
	}
	if cpt.storedTicket(t, id) != nil {
		t.Fatal("ticket must be removed after success")
	}
}

func TestTicketDeletedAtErrorLimit(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	tk := cpt.storedTicket(t, id)
	wrong := digitsString(append(append([]byte{}, tk.chars[:5]...), (tk.chars[5]+1)%10))

	for attempt := 0; attempt < defaultChallengeFails; attempt++ {
		if cpt.Verify(id, wrong) {
			t.Fatal("wrong guess must not succeed")
		}
	}
	if cpt.storedTicket(t, id) != nil {
		t.Fatal("ticket must be deleted once the error limit is reached")
	}
	if cpt.Verify(id, digitsString(tk.chars)) {
		t.Fatal("deleted ticket can never verify again")
	}
}

func TestReloadBumpsIssueAndInvalidatesOldTicket(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	old := cpt.storedTicket(t, id)

	newChars, err := cpt.regenerate(cpt.key(id))
	if err != nil {
		t.Fatalf("regenerate: %v", err)
	}
	current := cpt.storedTicket(t, id)
	if current.issue != old.issue+1 {
		t.Fatalf("expected issue %d, got %d", old.issue+1, current.issue)
	}
	if digitsString(current.chars) != digitsString(newChars) {
		t.Fatal("reloaded ticket must store the new digits")
	}

	type verifyResult struct {
		answer string
		passed bool
	}
	results := make(chan verifyResult, 2)
	start := make(chan struct{})
	go func() {
		<-start
		results <- verifyResult{"old", cpt.Verify(id, digitsString(old.chars))}
	}()
	go func() {
		<-start
		results <- verifyResult{"new", cpt.Verify(id, digitsString(newChars))}
	}()
	close(start)

	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		r := <-results
		got[r.answer] = r.passed
	}
	if got["old"] {
		t.Fatal("ticket from the previous image must be rejected")
	}
	if !got["new"] {
		t.Fatal("ticket matching the current image must pass exactly once")
	}
	if cpt.Verify(id, digitsString(newChars)) {
		t.Fatal("the current ticket must not verify twice")
	}
}

func TestLegacyRawBytesMigrated(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	key := cpt.key(id)
	legacy := []byte{1, 2, 3, 4, 5, 6}
	if err := store.Put(context.Background(), key, legacy, cpt.Expiration); err != nil {
		t.Fatalf("seed legacy value: %v", err)
	}

	if !cpt.Verify(id, "123456") {
		t.Fatal("legacy raw bytes must verify with default issue and counter")
	}
	val, _ := store.Get(context.Background(), key)
	if val != nil {
		t.Fatal("verified legacy ticket must be deleted")
	}
}

func TestLegacyRawBytesWrongGuessIsUpgraded(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	key := cpt.key(id)
	if err := store.Put(context.Background(), key, []byte{1, 2, 3, 4, 5, 6}, cpt.Expiration); err != nil {
		t.Fatalf("seed legacy value: %v", err)
	}

	if cpt.Verify(id, "654321") {
		t.Fatal("wrong guess must not succeed")
	}
	tk := cpt.storedTicket(t, id)
	if tk == nil {
		t.Fatal("legacy ticket must be upgraded instead of deleted on a recoverable miss")
	}
	if tk.issue != 1 || tk.failCount != 1 {
		t.Fatalf("migrated ticket should use default issue 1 and count the miss, got issue=%d failCount=%d", tk.issue, tk.failCount)
	}
	if !cpt.Verify(id, "123456") {
		t.Fatal("corrected answer must still pass after one wrong guess")
	}
}

func TestUnrecognizedStoredValueLeftUntouched(t *testing.T) {
	store := newMemoryStorage()
	cpt := newTestCaptcha(store)

	id, err := cpt.CreateCaptcha()
	if err != nil {
		t.Fatalf("create captcha: %v", err)
	}
	key := cpt.key(id)
	unknown := "a fragment the captcha package does not understand"
	if err := store.Put(context.Background(), key, unknown, cpt.Expiration); err != nil {
		t.Fatalf("seed unknown value: %v", err)
	}

	if cpt.Verify(id, "123456") {
		t.Fatal("unrecognized value can never verify")
	}
	val, _ := store.Get(context.Background(), key)
	if val != unknown {
		t.Fatalf("unrecognized value must be left untouched, got %#v", val)
	}
}
