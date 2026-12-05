package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	chunkUploadVersion = 1
	maxChunkCount      = 1 << 20
	chunkLockTimeout   = 10 * time.Second
	chunkLockStale     = 5 * time.Minute
	completedRetention = 10 * time.Minute
)

var (
	chunkIndexHeaderNames = []string{
		"X-Chunk-Index", "X-Chunk-Number", "X-Chunk-Idx", "X-Chunk-No", "X-Chunk",
		"X-Part-Index", "X-Part-Number", "X-Part",
		"X-File-Chunk-Index", "X-File-Chunk-Number", "X-Upload-Chunk-Index",
	}
	chunkIndexFormNames = []string{
		"chunk_index", "chunkIndex", "chunk-index", "chunk_number", "chunkNumber",
		"chunk_no", "chunkNo", "chunk_idx", "chunkIdx", "current_chunk", "currentChunk",
		"file_chunk_index", "fileChunkIndex", "part_index", "partIndex",
		"part_number", "partNumber", "part", "chunk",
	}
	chunkTotalHeaderNames = []string{
		"X-Chunk-Total", "X-Chunk-Count", "X-Chunks-Total", "X-Total-Chunk",
		"X-Total-Chunks", "X-Chunks", "X-Part-Count",
		"X-Part-Total", "X-Total-Parts", "X-File-Chunk-Total", "X-Upload-Chunk-Total",
	}
	chunkTotalFormNames = []string{
		"chunk_total", "chunkTotal", "total_chunks", "totalChunks",
		"chunk_total_count", "chunkTotalCount", "total_chunk", "totalChunk",
		"chunk_count", "chunkCount", "part_total", "partTotal",
		"total_parts", "totalParts", "parts", "chunks",
	}
	uploadIDHeaderNames = []string{
		"X-Upload-ID", "X-Upload-Id", "X-UploadID", "X-Upload", "X-Transfer-ID", "X-TransferID",
		"X-Session-ID", "X-SessionID", "X-File-ID", "X-FileID", "X-Identifier", "X-Resumable-ID",
	}
	uploadIDFormNames = []string{
		"upload_id", "uploadId", "uploadID", "upload", "transfer_id", "transferId",
		"session_id", "sessionId", "file_id", "fileId", "identifier",
		"resumable_id", "resumableId",
	}
	chunkHashHeaderNames  = []string{"X-Chunk-SHA256", "X-Chunk-Hash", "X-Content-SHA256"}
	chunkHashFormNames    = []string{"chunk_hash", "chunkHash", "sha256"}
	uploadSizeHeaderNames = []string{
		"X-Total-Size", "X-File-Size", "X-Upload-Size",
	}
	uploadSizeFormNames = []string{"total_size", "totalSize", "file_size", "fileSize"}

	chunkFileNamePattern = regexp.MustCompile(`(?i)(?:part|chunk|piece)[^0-9]*([0-9]+)(?:[^0-9]*(?:of|/)[^0-9]*([0-9]+))?`)
	numberPattern        = regexp.MustCompile(`[0-9]+`)
	chunkPairPattern     = regexp.MustCompile(`^([0-9]+)\s*(?:/|of)\s*([0-9]+)$`)
)

type chunkUploadMode int

const (
	chunkUploadModeIndexes chunkUploadMode = iota
	chunkUploadModeRanges
)

type chunkUploadRequest struct {
	uploadID  string
	mode      chunkUploadMode
	index     int
	total     int
	size      int64
	start     int64
	end       int64
	chunkHash string
}

type chunkManifest struct {
	Version     int                          `json:"version"`
	UploadID    string                       `json:"upload_id,omitempty"`
	Target      string                       `json:"target"`
	Mode        string                       `json:"mode"`
	TotalChunks int                          `json:"total_chunks,omitempty"`
	TotalSize   int64                        `json:"total_size,omitempty"`
	Chunks      map[string]chunkManifestItem `json:"chunks,omitempty"`
	Ranges      map[string]chunkManifestItem `json:"ranges,omitempty"`
}

type chunkManifestItem struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

type chunkRange struct {
	start int64
	end   int64
	path  string
}

type chunkRangeList []chunkRange

func (r chunkRangeList) Len() int           { return len(r) }
func (r chunkRangeList) Less(i, j int) bool { return r[i].start < r[j].start }
func (r chunkRangeList) Swap(i, j int)      { r[i], r[j] = r[j], r[i] }

type chunkLocalLock struct {
	mu   sync.Mutex
	refs int
}

var chunkLocalLocks = struct {
	sync.Mutex
	locks map[string]*chunkLocalLock
}{
	locks: make(map[string]*chunkLocalLock),
}

type completedChunkUpload struct {
	completedAt time.Time
	mode        chunkUploadMode
	total       int
	ranges      map[string]bool
}

var completedChunkUploads = struct {
	sync.Mutex
	uploads map[string]completedChunkUpload
}{
	uploads: make(map[string]completedChunkUpload),
}

func lockChunkUpload(key string) func() {
	chunkLocalLocks.Lock()
	lock := chunkLocalLocks.locks[key]
	if lock == nil {
		lock = &chunkLocalLock{}
		chunkLocalLocks.locks[key] = lock
	}
	lock.refs++
	chunkLocalLocks.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		chunkLocalLocks.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(chunkLocalLocks.locks, key)
		}
		chunkLocalLocks.Unlock()
	}
}

func (c *Controller) parseChunkUploadRequest(toFile string, fileHeader *multipart.FileHeader) (chunkUploadRequest, bool, error) {
	var req chunkUploadRequest

	indexValue := c.chunkUploadValue(chunkIndexHeaderNames, chunkIndexFormNames)
	totalValue := c.chunkUploadValue(chunkTotalHeaderNames, chunkTotalFormNames)
	sizeValue := c.chunkUploadValue(uploadSizeHeaderNames, uploadSizeFormNames)
	req.uploadID = c.chunkUploadValue(uploadIDHeaderNames, uploadIDFormNames)
	req.chunkHash = normalizeSHA256(c.chunkUploadValue(chunkHashHeaderNames, chunkHashFormNames))

	var (
		hasIndex      bool
		hasTotal      bool
		combinedTotal int
	)
	if indexValue != "" {
		if index, total, ok := parseChunkPair(indexValue); ok {
			req.index = index
			combinedTotal = total
			hasIndex = true
		} else {
			index, err := parseNonNegativeInt(indexValue)
			if err != nil {
				return req, true, fmt.Errorf("invalid chunk index %q: %w", indexValue, err)
			}
			req.index = index
			hasIndex = true
		}
	}
	if totalValue != "" {
		total, err := parseChunkTotal(totalValue)
		if err != nil {
			return req, true, err
		}
		if combinedTotal > 0 && combinedTotal != total {
			return req, true, fmt.Errorf("chunk total mismatch: %d and %d", combinedTotal, total)
		}
		req.total = total
		hasTotal = true
	} else if combinedTotal > 0 {
		req.total = combinedTotal
		hasTotal = true
	}
	if sizeValue != "" {
		size, err := strconv.ParseInt(strings.TrimSpace(sizeValue), 10, 64)
		if err != nil || size <= 0 {
			return req, true, fmt.Errorf("invalid upload size %q", sizeValue)
		}
		req.size = size
	}

	contentRange := c.Ctx.Request.Header.Get("Content-Range")
	if contentRange == "" {
		contentRange = c.Ctx.Request.FormValue("content_range")
	}
	var hasRange bool
	if contentRange != "" {
		start, end, totalSize, ok := parseByteContentRange(contentRange)
		if !ok {
			if hasIndex || hasTotal {
				return req, true, fmt.Errorf("invalid Content-Range %q", contentRange)
			}
		} else {
			hasRange = true
			req.start, req.end = start, end
			if totalSize > 0 {
				if req.size > 0 && req.size != totalSize {
					return req, true, fmt.Errorf("upload size mismatch: %d and %d", req.size, totalSize)
				}
				req.size = totalSize
			}
		}
	}

	filename := ""
	if fileHeader != nil {
		filename = fileHeader.Filename
	}
	if !hasIndex || !hasTotal {
		index, total, ok := parseChunkFilename(filename, req.total)
		if ok {
			if !hasIndex {
				req.index = index
				hasIndex = true
			}
			if !hasTotal && total > 0 {
				req.total = total
				hasTotal = true
			}
		}
	}

	if !hasIndex && !hasTotal && !hasRange {
		return req, false, nil
	}

	if hasIndex && !hasTotal && !hasRange {
		req.mode = chunkUploadModeIndexes
		return req, true, nil
	}
	if hasIndex && hasTotal {
		if req.total <= 0 {
			return req, true, errors.New("chunk total must be positive")
		}
		if req.total > maxChunkCount {
			return req, true, fmt.Errorf("chunk total %d exceeds limit %d", req.total, maxChunkCount)
		}
		if req.index > req.total {
			return req, true, fmt.Errorf("chunk index %d is outside total %d", req.index, req.total)
		}
		req.mode = chunkUploadModeIndexes
		return req, true, nil
	}
	if hasRange {
		if req.start < 0 || req.end < req.start {
			return req, true, fmt.Errorf("invalid byte range %d-%d", req.start, req.end)
		}
		if req.size > 0 && req.end >= req.size {
			return req, true, fmt.Errorf("byte range %d-%d exceeds upload size %d", req.start, req.end, req.size)
		}
		req.mode = chunkUploadModeRanges
		return req, true, nil
	}
	if hasTotal {
		return req, true, fmt.Errorf("chunk index is required for %q", toFile)
	}
	return req, false, nil
}

func (c *Controller) chunkUploadValue(headerNames, formNames []string) string {
	for _, name := range headerNames {
		if value := c.Ctx.Request.Header.Get(name); value != "" {
			return strings.TrimSpace(value)
		}
	}
	for _, name := range formNames {
		if value := c.Ctx.Request.FormValue(name); value != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func parseNonNegativeInt(value string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, errors.New("must not be negative")
	}
	return n, nil
}

func parseChunkPair(value string) (index, total int, ok bool) {
	match := chunkPairPattern.FindStringSubmatch(strings.ToLower(strings.TrimSpace(value)))
	if len(match) != 3 {
		return 0, 0, false
	}
	index, indexErr := strconv.Atoi(match[1])
	total, totalErr := strconv.Atoi(match[2])
	if indexErr != nil || totalErr != nil || index < 0 || total <= 0 || total > maxChunkCount {
		return 0, 0, false
	}
	return index, total, true
}

func parseChunkTotal(value string) (int, error) {
	total, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("invalid chunk total %q: %w", value, err)
	}
	if total <= 0 {
		return 0, fmt.Errorf("chunk total %d must be positive", total)
	}
	if total > maxChunkCount {
		return 0, fmt.Errorf("chunk total %d exceeds limit %d", total, maxChunkCount)
	}
	return total, nil
}

func parseChunkFilename(filename string, totalHint int) (index int, total int, ok bool) {
	if filename == "" {
		return 0, 0, false
	}
	base := filepath.Base(filename)
	if match := chunkFileNamePattern.FindStringSubmatch(base); len(match) > 0 {
		index, err := strconv.Atoi(match[1])
		if err != nil {
			return 0, 0, false
		}
		if len(match) > 2 && match[2] != "" {
			total, _ = strconv.Atoi(match[2])
		}
		return index, total, true
	}
	if totalHint <= 0 {
		return 0, 0, false
	}
	numbers := numberPattern.FindAllString(base, -1)
	for i := len(numbers) - 1; i >= 0; i-- {
		n, err := strconv.Atoi(numbers[i])
		if err == nil && n >= 0 && n <= totalHint {
			return n, 0, true
		}
	}
	return 0, 0, false
}

func parseByteContentRange(value string) (start, end, total int64, ok bool) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "bytes=") {
		value = strings.TrimPrefix(value, "bytes=")
	} else if fields := strings.Fields(value); len(fields) == 2 && strings.EqualFold(fields[0], "bytes") {
		value = fields[1]
	}
	parts := strings.Split(value, "/")
	if len(parts) != 2 {
		return 0, 0, 0, false
	}
	bounds := strings.Split(strings.TrimSpace(parts[0]), "-")
	if len(bounds) != 2 {
		return 0, 0, 0, false
	}
	start, err := strconv.ParseInt(strings.TrimSpace(bounds[0]), 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	end, err = strconv.ParseInt(strings.TrimSpace(bounds[1]), 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	totalText := strings.TrimSpace(parts[1])
	if totalText != "*" {
		total, err = strconv.ParseInt(totalText, 10, 64)
		if err != nil || total <= 0 {
			return 0, 0, 0, false
		}
	}
	return start, end, total, true
}

func normalizeSHA256(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "sha256:")
	return value
}

func (c *Controller) saveChunkBatch(fileHeaders []*multipart.FileHeader, toFile string, baseReq chunkUploadRequest, chunked bool, buf []byte) (bool, error) {
	if len(fileHeaders) <= 1 {
		return false, nil
	}
	indexes := make([]int, len(fileHeaders))
	total := baseReq.total
	namedChunks := false
	for i, fileHeader := range fileHeaders {
		index, chunkTotal, ok := parseChunkFilename(fileHeader.Filename, total)
		if !ok {
			indexes[i] = -1
			continue
		}
		namedChunks = true
		indexes[i] = index
		if total == 0 && chunkTotal > 0 {
			total = chunkTotal
		}
	}
	if !chunked && !namedChunks {
		return false, nil
	}
	if baseReq.mode == chunkUploadModeRanges && !namedChunks {
		return false, nil
	}

	if total == 0 {
		minIndex, maxIndex := indexes[0], indexes[0]
		for _, index := range indexes {
			if index < 0 {
				continue
			}
			if index < minIndex || minIndex < 0 {
				minIndex = index
			}
			if index > maxIndex {
				maxIndex = index
			}
		}
		if minIndex < 0 {
			total = len(fileHeaders)
		} else if minIndex == 1 {
			total = maxIndex
		} else {
			total = maxIndex + 1
		}
	}
	if total <= 0 || total > maxChunkCount {
		return true, fmt.Errorf("invalid chunk total %d", total)
	}
	seen := make(map[int]bool, len(fileHeaders))
	for i, index := range indexes {
		if index < 0 {
			index = i
		}
		if index > total {
			return true, fmt.Errorf("chunk index %d is outside total %d", index, total)
		}
		indexes[i] = index
		seen[index] = true
	}
	if len(seen) != len(fileHeaders) {
		return true, errors.New("multipart request contains duplicate chunk indexes")
	}

	for i, fileHeader := range fileHeaders {
		chunk, err := fileHeader.Open()
		if err != nil {
			return true, err
		}
		req := baseReq
		req.mode = chunkUploadModeIndexes
		req.index = indexes[i]
		req.total = total
		req.chunkHash = ""
		err = c.saveChunkToFile(chunk, toFile, req, buf)
		if closeErr := chunk.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
		if err != nil {
			return true, err
		}
	}
	return true, nil
}

func (c *Controller) saveChunkToFile(src io.Reader, toFile string, req chunkUploadRequest, buf []byte) error {
	absTarget, err := filepath.Abs(toFile)
	if err != nil {
		return err
	}
	stagingDir := chunkStagingDir(absTarget, req.uploadID)
	releaseLocal := lockChunkUpload(stagingDir)
	defer releaseLocal()

	ctx := context.Background()
	if c.Ctx.Request != nil && c.Ctx.Request.Context() != nil {
		ctx = c.Ctx.Request.Context()
	}
	releaseFile, err := acquireChunkFileLock(ctx, stagingDir+".lock")
	if err != nil {
		return err
	}
	defer releaseFile()

	if _, statErr := os.Stat(stagingDir); errors.Is(statErr, os.ErrNotExist) &&
		isCompletedChunkRequest(stagingDir, req) {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(stagingDir, "chunks"), 0o700); err != nil {
		return err
	}
	manifest, err := loadChunkManifest(stagingDir)
	if err != nil {
		return err
	}
	if err := prepareChunkManifest(manifest, absTarget, req); err != nil {
		return err
	}

	var (
		name string
		meta chunkManifestItem
	)
	switch req.mode {
	case chunkUploadModeIndexes:
		name = fmt.Sprintf("chunk-%d", req.index)
	case chunkUploadModeRanges:
		name = fmt.Sprintf("range-%d-%d", req.start, req.end)
	default:
		return fmt.Errorf("unsupported chunk upload mode %d", req.mode)
	}
	meta, err = writeChunkFile(filepath.Join(stagingDir, "chunks"), name, src, buf, req.chunkHash)
	if err != nil {
		return err
	}
	if req.mode == chunkUploadModeRanges && meta.Size != req.end-req.start+1 {
		return fmt.Errorf("chunk size %d does not match range %d-%d", meta.Size, req.start, req.end)
	}

	switch req.mode {
	case chunkUploadModeIndexes:
		manifest.Chunks[strconv.Itoa(req.index)] = meta
	case chunkUploadModeRanges:
		manifest.Ranges[strconv.FormatInt(req.start, 10)] = meta
	}
	if err := saveChunkManifest(stagingDir, manifest); err != nil {
		return err
	}

	var complete bool
	switch req.mode {
	case chunkUploadModeIndexes:
		complete, err = c.assembleIndexedChunks(stagingDir, toFile, manifest, req)
	case chunkUploadModeRanges:
		complete, err = c.assembleRangeChunks(stagingDir, toFile, manifest, req)
	}
	if err != nil || !complete {
		return err
	}
	if err := os.RemoveAll(stagingDir); err != nil {
		return fmt.Errorf("remove chunk staging directory: %w", err)
	}
	rememberCompletedChunkUpload(stagingDir, req, manifest)
	return nil
}

func prepareChunkManifest(manifest *chunkManifest, target string, req chunkUploadRequest) error {
	if manifest.Version == 0 {
		manifest.Version = chunkUploadVersion
	}
	if manifest.UploadID == "" {
		manifest.UploadID = req.uploadID
	}
	if manifest.Target == "" {
		manifest.Target = target
	} else if manifest.Target != target {
		return errors.New("chunk staging directory belongs to a different target")
	}
	mode := "indexes"
	if req.mode == chunkUploadModeRanges {
		mode = "ranges"
	}
	if manifest.Mode == "" {
		manifest.Mode = mode
	} else if manifest.Mode != mode {
		return fmt.Errorf("chunk upload mode changed from %s to %s", manifest.Mode, mode)
	}
	if manifest.Chunks == nil {
		manifest.Chunks = make(map[string]chunkManifestItem)
	}
	if manifest.Ranges == nil {
		manifest.Ranges = make(map[string]chunkManifestItem)
	}
	if req.mode == chunkUploadModeIndexes {
		if manifest.TotalChunks != 0 && req.total != 0 && manifest.TotalChunks != req.total {
			return fmt.Errorf("chunk total changed from %d to %d", manifest.TotalChunks, req.total)
		}
		if req.total != 0 {
			manifest.TotalChunks = req.total
		}
	}
	if req.size > 0 {
		if manifest.TotalSize > 0 && manifest.TotalSize != req.size {
			return fmt.Errorf("upload size changed from %d to %d", manifest.TotalSize, req.size)
		}
		manifest.TotalSize = req.size
	}
	return nil
}

func isCompletedChunkRequest(key string, req chunkUploadRequest) bool {
	completedChunkUploads.Lock()
	defer completedChunkUploads.Unlock()
	completed, ok := completedChunkUploads.uploads[key]
	if !ok {
		return false
	}
	if time.Since(completed.completedAt) > completedRetention {
		delete(completedChunkUploads.uploads, key)
		return false
	}
	if completed.mode != req.mode {
		return false
	}
	switch req.mode {
	case chunkUploadModeIndexes:
		total := req.total
		if total == 0 {
			total = completed.total
		}
		return completed.total > 0 && total == completed.total && req.index <= completed.total
	case chunkUploadModeRanges:
		return completed.ranges[strconv.FormatInt(req.start, 10)]
	default:
		return false
	}
}

func rememberCompletedChunkUpload(key string, req chunkUploadRequest, manifest *chunkManifest) {
	completed := completedChunkUpload{
		completedAt: time.Now(),
		mode:        req.mode,
		total:       manifest.TotalChunks,
	}
	if req.mode == chunkUploadModeRanges {
		completed.ranges = make(map[string]bool, len(manifest.Ranges))
		for start := range manifest.Ranges {
			completed.ranges[start] = true
		}
	}

	completedChunkUploads.Lock()
	defer completedChunkUploads.Unlock()
	if len(completedChunkUploads.uploads) >= 1024 {
		for uploadKey, upload := range completedChunkUploads.uploads {
			if time.Since(upload.completedAt) > completedRetention {
				delete(completedChunkUploads.uploads, uploadKey)
			}
		}
		if len(completedChunkUploads.uploads) >= 1024 {
			for uploadKey := range completedChunkUploads.uploads {
				delete(completedChunkUploads.uploads, uploadKey)
				break
			}
		}
	}
	completedChunkUploads.uploads[key] = completed
}

func writeChunkFile(chunksDir, name string, src io.Reader, buf []byte, expectedHash string) (chunkManifestItem, error) {
	tmp, err := os.CreateTemp(chunksDir, ".incoming-*")
	if err != nil {
		return chunkManifestItem{}, err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	hasher := sha256.New()
	writer := io.MultiWriter(tmp, hasher)
	size, err := io.CopyBuffer(writer, src, copyBuffer(buf))
	if closeErr := tmp.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return chunkManifestItem{}, err
	}
	hash := hex.EncodeToString(hasher.Sum(nil))
	if expectedHash != "" && expectedHash != hash {
		return chunkManifestItem{}, fmt.Errorf("chunk checksum mismatch: expected %s, got %s", expectedHash, hash)
	}
	if err := os.Rename(tmpName, filepath.Join(chunksDir, name)); err != nil {
		return chunkManifestItem{}, err
	}
	return chunkManifestItem{Size: size, SHA256: hash}, nil
}

func copyBuffer(buf []byte) []byte {
	if len(buf) == 0 {
		return make([]byte, bytePerKb*copyBufferKb)
	}
	return buf
}

func saveFileAtomically(src io.Reader, toFile string, buf []byte) error {
	targetDir := filepath.Dir(toFile)
	tmp, err := os.CreateTemp(targetDir, "."+filepath.Base(toFile)+".incoming-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	_, err = io.CopyBuffer(onlyWriter{tmp}, src, copyBuffer(buf))
	if closeErr := tmp.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	perm := os.FileMode(filePerm)
	if info, statErr := os.Stat(toFile); statErr == nil {
		perm = info.Mode().Perm()
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, toFile)
}

func chunkStagingDir(absTarget, uploadID string) string {
	hash := sha256.Sum256([]byte(absTarget + "\x00" + uploadID))
	return filepath.Join(filepath.Dir(absTarget), fmt.Sprintf(".beego-upload-%x", hash[:16]))
}

func loadChunkManifest(stagingDir string) (*chunkManifest, error) {
	manifest := &chunkManifest{}
	path := filepath.Join(stagingDir, "manifest.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return manifest, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, manifest); err != nil {
		return &chunkManifest{}, nil
	}
	return manifest, nil
}

func saveChunkManifest(stagingDir string, manifest *chunkManifest) error {
	data, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(stagingDir, ".manifest-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(stagingDir, "manifest.json"))
}

func (c *Controller) assembleIndexedChunks(stagingDir, toFile string, manifest *chunkManifest, req chunkUploadRequest) (bool, error) {
	total := req.total
	if total == 0 {
		total = manifest.TotalChunks
	}
	seen, err := scanIndexedChunks(filepath.Join(stagingDir, "chunks"))
	if err != nil {
		return false, err
	}
	order, ok := chunkOrder(seen, total)
	if !ok {
		return false, nil
	}
	return true, assembleChunks(stagingDir, toFile, order, manifest.TotalSize)
}

func (c *Controller) assembleRangeChunks(stagingDir, toFile string, manifest *chunkManifest, req chunkUploadRequest) (bool, error) {
	expectedSize := req.size
	if expectedSize <= 0 {
		expectedSize = manifest.TotalSize
	}
	ranges, err := scanRangeChunks(filepath.Join(stagingDir, "chunks"))
	if err != nil {
		return false, err
	}
	if expectedSize <= 0 || len(ranges) == 0 {
		return false, nil
	}
	if ranges[0].start != 0 {
		return false, nil
	}
	for i := 1; i < len(ranges); i++ {
		if ranges[i].start != ranges[i-1].end+1 {
			return false, nil
		}
	}
	if ranges[len(ranges)-1].end != expectedSize-1 {
		return false, nil
	}
	for _, item := range ranges {
		if item.end < item.start {
			return false, nil
		}
	}
	fileRanges := make([]chunkRange, len(ranges))
	for i, item := range ranges {
		fileRanges[i] = item
	}
	return true, assembleRangeFiles(stagingDir, toFile, fileRanges, expectedSize)
}

func scanIndexedChunks(chunksDir string) (map[int]bool, error) {
	seen := make(map[int]bool)
	entries, err := os.ReadDir(chunksDir)
	if errors.Is(err, os.ErrNotExist) {
		return seen, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "chunk-") {
			continue
		}
		index, err := strconv.Atoi(strings.TrimPrefix(entry.Name(), "chunk-"))
		if err == nil && index >= 0 {
			seen[index] = true
		}
	}
	return seen, nil
}

func chunkOrder(seen map[int]bool, total int) ([]int, bool) {
	if total <= 0 || total > maxChunkCount {
		return nil, false
	}
	for _, base := range []int{0, 1} {
		order := make([]int, total)
		complete := true
		for i := 0; i < total; i++ {
			index := base + i
			if !seen[index] {
				complete = false
				break
			}
			order[i] = index
		}
		if complete {
			return order, true
		}
	}
	return nil, false
}

func scanRangeChunks(chunksDir string) (chunkRangeList, error) {
	var ranges chunkRangeList
	entries, err := os.ReadDir(chunksDir)
	if errors.Is(err, os.ErrNotExist) {
		return ranges, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "range-") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(entry.Name(), "range-"), "-")
		if len(parts) != 2 {
			continue
		}
		start, startErr := strconv.ParseInt(parts[0], 10, 64)
		end, endErr := strconv.ParseInt(parts[1], 10, 64)
		if startErr != nil || endErr != nil {
			continue
		}
		ranges = append(ranges, chunkRange{
			start: start,
			end:   end,
			path:  filepath.Join(chunksDir, entry.Name()),
		})
	}
	sort.Sort(ranges)
	return ranges, nil
}

func assembleChunks(stagingDir, toFile string, order []int, expectedSize int64) error {
	chunksDir := filepath.Join(stagingDir, "chunks")
	paths := make([]string, len(order))
	var total int64
	for i, index := range order {
		path := filepath.Join(chunksDir, fmt.Sprintf("chunk-%d", index))
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		paths[i] = path
		total += info.Size()
	}
	if expectedSize > 0 && total != expectedSize {
		return fmt.Errorf("assembled size %d does not match expected size %d", total, expectedSize)
	}
	return assembleChunkFiles(stagingDir, toFile, func(write func(string) error) error {
		for _, path := range paths {
			if err := write(path); err != nil {
				return err
			}
		}
		return nil
	})
}

func assembleRangeFiles(stagingDir, toFile string, ranges []chunkRange, expectedSize int64) error {
	var total int64
	for _, item := range ranges {
		info, err := os.Stat(item.path)
		if err != nil {
			return err
		}
		total += info.Size()
	}
	if expectedSize > 0 && total != expectedSize {
		return fmt.Errorf("assembled size %d does not match expected size %d", total, expectedSize)
	}
	return assembleChunkFiles(stagingDir, toFile, func(write func(string) error) error {
		for _, item := range ranges {
			if err := write(item.path); err != nil {
				return err
			}
		}
		return nil
	})
}

func assembleChunkFiles(stagingDir, toFile string, writeFiles func(write func(string) error) error) error {
	targetDir := filepath.Dir(toFile)
	tmp, err := os.CreateTemp(targetDir, "."+filepath.Base(toFile)+".assembling-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()

	write := func(path string) error {
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer func() {
			_ = src.Close()
		}()
		_, err = io.Copy(tmp, src)
		return err
	}
	if err := writeFiles(write); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	perm := os.FileMode(filePerm)
	if info, statErr := os.Stat(toFile); statErr == nil {
		perm = info.Mode().Perm()
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, toFile)
}

func acquireChunkFileLock(ctx context.Context, path string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(chunkLockTimeout)
	for {
		err := os.Mkdir(path, 0o700)
		if err == nil {
			return func() {
				_ = os.RemoveAll(path)
			}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if info, statErr := os.Stat(path); statErr == nil && time.Since(info.ModTime()) > chunkLockStale {
			_ = os.RemoveAll(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for chunk upload lock %s", path)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}
