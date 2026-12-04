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

// Package captcha implements generation and verification of image CAPTCHAs.
// an example for use captcha
//
// ```
// package controllers
//
// import (
//
//	"github.com/beego/beego/v2"
//	"github.com/beego/beego/v2/client/cache"
//	"github.com/beego/beego/v2/server/web/captcha"
//
// )
//
// var cpt *captcha.Captcha
//
//	func init() {
//		// use beego cache system store the captcha data
//		store := cache.NewMemoryCache()
//		cpt = captcha.NewWithFilter("/captcha/", store)
//	}
//
//	type MainController struct {
//		beego.Controller
//	}
//
//	func (this *MainController) Get() {
//		this.TplName = "index.tpl"
//	}
//
//	func (this *MainController) Post() {
//		this.TplName = "index.tpl"
//
//		this.Data["Success"] = cpt.VerifyReq(this.Ctx.Request)
//	}
//
// ```
//
// template usage
//
// ```
// {{.Success}}
// <form action="/" method="post">
//
//	{{create_captcha}}
//	<input name="captcha" type="text">
//
// </form>
// ```
package captcha

import (
	"bytes"
	context2 "context"
	"fmt"
	"html/template"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/beego/beego/v2/core/logs"
	"github.com/beego/beego/v2/core/utils"
	"github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/server/web/context"
)

var defaultChars = []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}

const (
	// default captcha attributes
	challengeNums    = 6
	expiration       = 600 * time.Second
	fieldIDName      = "captcha_id"
	fieldCaptchaName = "captcha"
	cachePrefix      = "captcha_"
	defaultURLPrefix = "/captcha/"
	// defaultChallengeFails is the number of wrong guesses a ticket survives.
	defaultChallengeFails = 3
	// ticketMagic prefixes the serialized ticket so legacy raw bytes can be told apart.
	ticketMagic = "captcha-ticket-v1:"
	// gateShardCount shards the per-ticket locks to reduce contention.
	gateShardCount = 16
	// gateSweepEvery limits how often a shard sweeps expired entries.
	gateSweepEvery = 8
	// gateSweepAt triggers a sweep once a shard grows past this size.
	gateSweepAt = 1024
)

// ticket is the value stored under a captcha id.
// It carries the expected digits, an issue number bumped on every image
// regeneration, and the number of failed verifications recorded so far.
type ticket struct {
	chars     []byte
	issue     uint64
	failCount int
}

// encode serializes a ticket into a self-describing byte slice.
func (t *ticket) encode() []byte {
	buf := bytes.NewBuffer(make([]byte, 0, len(ticketMagic)+len(t.chars)+24))
	buf.WriteString(ticketMagic)
	fmt.Fprintf(buf, "%d:", t.issue)
	fmt.Fprintf(buf, "%d:", t.failCount)
	buf.Write(t.chars)
	return buf.Bytes()
}

// decodeTicket parses a stored value into a ticket.
// Legacy values that are still the raw challenge bytes are migrated to the
// default issue and error counter. Values that cannot be recognized are
// reported as such and left untouched.
func decodeTicket(val interface{}) (t *ticket, migrated bool, ok bool) {
	raw, isBytes := val.([]byte)
	if !isBytes {
		return nil, false, false
	}
	if bytes.HasPrefix(raw, []byte(ticketMagic)) {
		body := raw[len(ticketMagic):]
		fields := bytes.SplitN(body, []byte(":"), 3)
		if len(fields) != 3 {
			return nil, false, false
		}
		issue, ok1 := parseUint64(fields[0])
		failCount, ok2 := parseInt(fields[1])
		if !ok1 || !ok2 || issue == 0 {
			return nil, false, false
		}
		chars := fields[2]
		if len(chars) == 0 {
			return nil, false, false
		}
		return &ticket{
			chars:     append([]byte(nil), chars...),
			issue:     issue,
			failCount: failCount,
		}, false, true
	}
	if len(raw) == 0 {
		return nil, false, false
	}
	// Legacy bare challenge bytes: fill in the default issue and counter.
	return &ticket{
		chars:     append([]byte(nil), raw...),
		issue:     1,
		failCount: 0,
	}, true, true
}

func parseUint64(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return n, true
}

func parseInt(b []byte) (int, bool) {
	n, ok := parseUint64(b)
	return int(n), ok
}

// gateEntry serializes every operation on one captcha id and remembers the
// latest known issue and whether the ticket has already been consumed locally.
type gateEntry struct {
	mu       sync.Mutex
	issue    uint64
	consumed bool
	expireAt time.Time
}

type gateShard struct {
	mu      sync.Mutex
	entries map[string]*gateEntry
	hits    int
}

// ticketGate hands out a per-ticket lock so verification and regeneration
// for the same captcha id are queued instead of racing each other.
type ticketGate struct {
	shards     [gateShardCount]gateShard
	expiration time.Duration
}

func newTicketGate(expiration time.Duration) *ticketGate {
	g := &ticketGate{expiration: expiration}
	for i := range g.shards {
		g.shards[i].entries = make(map[string]*gateEntry)
	}
	return g
}

func (g *ticketGate) shard(key string) *gateShard {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return &g.shards[h%gateShardCount]
}

func (s *gateShard) sweep(now time.Time) {
	for key, entry := range s.entries {
		if now.After(entry.expireAt) {
			delete(s.entries, key)
		}
	}
	s.hits = 0
}

// lock returns the entry for key, creating it when needed. The caller must
// call unlock once the critical section is finished.
func (g *ticketGate) lock(key string) (*gateEntry, func()) {
	now := time.Now()
	shard := g.shard(key)
	shard.mu.Lock()
	shard.hits++
	if shard.hits%gateSweepEvery == 0 || len(shard.entries) > gateSweepAt {
		shard.sweep(now)
	}
	entry, ok := shard.entries[key]
	if !ok || now.After(entry.expireAt) {
		entry = &gateEntry{expireAt: now.Add(g.expiration)}
		shard.entries[key] = entry
	}
	shard.mu.Unlock()

	entry.mu.Lock()
	return entry, entry.mu.Unlock
}

// Captcha struct
type Captcha struct {
	// beego cache store
	store Storage

	// gate serializes verify and reload operations per captcha id
	gate *ticketGate

	// url prefix for captcha image
	URLPrefix string

	// specify captcha id input field name
	FieldIDName string
	// specify captcha result input field name
	FieldCaptchaName string

	// captcha image width and height
	StdWidth  int
	StdHeight int

	// captcha chars nums
	ChallengeNums int

	// captcha expiration seconds
	Expiration time.Duration

	// cache key prefix
	CachePrefix string

	// MaxChallengeFails is how many wrong attempts keep the ticket alive.
	// The ticket is deleted once the limit is reached; zero uses the default.
	MaxChallengeFails int
}

// generate key string
func (c *Captcha) key(id string) string {
	return c.CachePrefix + id
}

// generate rand chars with default chars
func (c *Captcha) genRandChars() []byte {
	return utils.RandomCreateBytes(c.ChallengeNums, defaultChars...)
}

func (c *Captcha) maxChallengeFails() int {
	if c.MaxChallengeFails > 0 {
		return c.MaxChallengeFails
	}
	return defaultChallengeFails
}

// loadTicket reads and decodes the ticket stored under key.
// Unrecognized stored values are returned as ok=false and left untouched.
func (c *Captcha) loadTicket(key string) (*ticket, bool) {
	val, err := c.store.Get(context2.Background(), key)
	if err != nil || val == nil {
		return nil, false
	}
	t, _, ok := decodeTicket(val)
	return t, ok
}

// regenerate replaces the ticket behind an existing id, bumping its issue
// number so every ticket issued by a previous image stops verifying.
func (c *Captcha) regenerate(key string) ([]byte, error) {
	entry, unlock := c.gate.lock(key)
	defer unlock()

	nextIssue := entry.issue + 1
	if current, ok := c.loadTicket(key); ok && current.issue >= nextIssue {
		nextIssue = current.issue + 1
	}
	t := &ticket{
		chars:     c.genRandChars(),
		issue:     nextIssue,
		failCount: 0,
	}
	if err := c.store.Put(context2.Background(), key, t.encode(), c.Expiration); err != nil {
		return nil, err
	}
	entry.issue = nextIssue
	entry.consumed = false
	entry.expireAt = time.Now().Add(c.Expiration)
	return t.chars, nil
}

// Handler beego filter handler for serve captcha image
func (c *Captcha) Handler(ctx *context.Context) {
	var chars []byte

	id := path.Base(ctx.Request.RequestURI)
	if i := strings.Index(id, "."); i != -1 {
		id = id[:i]
	}

	key := c.key(id)

	if len(ctx.Input.Query("reload")) > 0 {
		var err error
		chars, err = c.regenerate(key)
		if err != nil {
			ctx.Output.SetStatus(500)
			ctx.WriteString("captcha reload error")
			logs.Error("Reload Create Captcha Error:", err)
			return
		}
	} else {
		t, ok := c.loadTicket(key)
		if !ok {
			ctx.Output.SetStatus(404)
			ctx.WriteString("captcha not found")
			return
		}
		chars = t.chars
	}

	img := NewImage(chars, c.StdWidth, c.StdHeight)
	if _, err := img.WriteTo(ctx.ResponseWriter); err != nil {
		logs.Error("Write Captcha Image Error:", err)
	}
}

// CreateCaptchaHTML template func for output html
func (c *Captcha) CreateCaptchaHTML() template.HTML {
	value, err := c.CreateCaptcha()
	if err != nil {
		logs.Error("Create Captcha Error:", err)
		return ""
	}

	// create html
	return template.HTML(fmt.Sprintf(`<input type="hidden" name="%s" value="%s">`+
		`<a class="captcha" href="javascript:">`+
		`<img onclick="this.src=('%s%s.png?reload='+(new Date()).getTime())" class="captcha-img" src="%s%s.png">`+
		`</a>`, c.FieldIDName, value, c.URLPrefix, value, c.URLPrefix, value))
}

// CreateCaptcha create a new captcha id
func (c *Captcha) CreateCaptcha() (string, error) {
	// generate captcha id
	id := string(utils.RandomCreateBytes(15))

	// get the captcha chars
	chars := c.genRandChars()

	t := &ticket{
		chars:     chars,
		issue:     1,
		failCount: 0,
	}

	// save to store
	if err := c.store.Put(context2.Background(), c.key(id), t.encode(), c.Expiration); err != nil {
		return "", err
	}

	return id, nil
}

// VerifyReq verify from a request
func (c *Captcha) VerifyReq(req *http.Request) bool {
	req.ParseForm()
	return c.Verify(req.Form.Get(c.FieldIDName), req.Form.Get(c.FieldCaptchaName))
}

// Verify direct verify id and challenge string
func (c *Captcha) Verify(id string, challenge string) (success bool) {
	if challenge == "" || id == "" {
		return
	}

	key := c.key(id)
	entry, unlock := c.gate.lock(key)
	defer unlock()

	// Local consumption stamp blocks the second request before touching the store.
	if entry.consumed {
		return
	}

	t, ok := c.loadTicket(key)
	if !ok {
		return
	}

	if t.issue < entry.issue {
		// A newer image has been issued. Reject the stale ticket without
		// deleting the current one from the shared store.
		entry.consumed = true
		return
	}
	entry.issue = t.issue

	if len(t.chars) != len(challenge) {
		c.registerFailure(key, entry, t)
		return
	}

	for i := range t.chars {
		if t.chars[i] != challenge[i]-48 {
			c.registerFailure(key, entry, t)
			return
		}
	}

	c.consume(key, entry)
	return true
}

// consume marks the ticket as used locally and removes it from the store,
// guaranteeing that one image can only verify successfully once.
func (c *Captcha) consume(key string, entry *gateEntry) {
	entry.consumed = true
	if err := c.store.Delete(context2.Background(), key); err != nil {
		logs.Error("Delete Consumed Captcha Error:", err)
	}
}

// registerFailure records a wrong guess. The ticket stays alive while the
// error counter is below the limit and is only deleted once the limit is hit.
func (c *Captcha) registerFailure(key string, entry *gateEntry, t *ticket) {
	t.failCount++
	if t.failCount < c.maxChallengeFails() {
		if err := c.store.Put(context2.Background(), key, t.encode(), c.Expiration); err != nil {
			logs.Error("Persist Captcha Failure Error:", err)
		}
		return
	}
	c.consume(key, entry)
}

// NewCaptcha create a new captcha.Captcha
func NewCaptcha(urlPrefix string, store Storage) *Captcha {
	cpt := &Captcha{}
	cpt.store = store
	cpt.FieldIDName = fieldIDName
	cpt.FieldCaptchaName = fieldCaptchaName
	cpt.ChallengeNums = challengeNums
	cpt.Expiration = expiration
	cpt.CachePrefix = cachePrefix
	cpt.MaxChallengeFails = defaultChallengeFails
	cpt.StdWidth = stdWidth
	cpt.StdHeight = stdHeight
	cpt.gate = newTicketGate(cpt.Expiration)

	if urlPrefix == "" {
		urlPrefix = defaultURLPrefix
	}

	if urlPrefix[len(urlPrefix)-1] != '/' {
		urlPrefix += "/"
	}

	cpt.URLPrefix = urlPrefix

	return cpt
}

// NewWithFilter create a new captcha.Captcha and auto AddFilter for serve captacha image
// and add a template func for output html
func NewWithFilter(urlPrefix string, store Storage) *Captcha {
	cpt := NewCaptcha(urlPrefix, store)

	// create filter for serve captcha image
	web.InsertFilter(cpt.URLPrefix+"*", web.BeforeRouter, cpt.Handler)

	// add to template func map
	web.AddFuncMap("create_captcha", cpt.CreateCaptchaHTML)

	return cpt
}

type Storage interface {
	// Get a cached value by key.
	Get(ctx context2.Context, key string) (interface{}, error)
	// Set a cached value with key and expire time.
	Put(ctx context2.Context, key string, val interface{}, timeout time.Duration) error
	// Delete cached value by key.
	Delete(ctx context2.Context, key string) error
}
