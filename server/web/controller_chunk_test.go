package web

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type chunkTestController struct {
	Controller
}

func (c *chunkTestController) Save() {
	target := c.Ctx.Input.Query("target")
	if target == "" {
		c.Ctx.Output.SetStatus(http.StatusBadRequest)
		c.Ctx.WriteString("missing target")
		return
	}
	if err := c.SaveToFile(fileKey, target); err != nil {
		c.Ctx.Output.SetStatus(http.StatusInternalServerError)
		c.Ctx.WriteString(err.Error())
		return
	}
	c.Ctx.WriteString("ok")
}

func newChunkTestHandler() *ControllerRegister {
	handler := NewControllerRegister()
	handler.Add("/upload", &chunkTestController{},
		WithRouterMethods(&chunkTestController{}, "post:Save"))
	return handler
}

func postChunk(t *testing.T, handler *ControllerRegister, target, filename string, content []byte, headers, form map[string]string) {
	t.Helper()
	body, contentType, err := createChunkBody(filename, content, form)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/upload?target="+url.QueryEscape(target), body)
	req.Header.Set("Content-Type", contentType)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	response := recorder.Result()
	defer func() {
		_ = response.Body.Close()
	}()
	responseBody, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode, string(responseBody))
}

func createChunkBody(filename string, content []byte, form map[string]string) (io.Reader, string, error) {
	buffer := new(bytes.Buffer)
	writer := multipart.NewWriter(buffer)
	for key, value := range form {
		field, err := writer.CreateFormField(key)
		if err != nil {
			return nil, "", err
		}
		if _, err := field.Write([]byte(value)); err != nil {
			return nil, "", err
		}
	}
	filePart, err := writer.CreateFormFile(fileKey, filename)
	if err != nil {
		return nil, "", err
	}
	if _, err := filePart.Write(content); err != nil {
		return nil, "", err
	}
	if err := writer.Close(); err != nil {
		return nil, "", err
	}
	return buffer, writer.FormDataContentType(), nil
}

func assertFileContent(t *testing.T, path, expected string) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, expected, string(data))
}

func countChunkFiles(t *testing.T, stagingDir string) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(stagingDir, "chunks"))
	require.NoError(t, err)
	count := 0
	for _, entry := range entries {
		if !entry.IsDir() && entry.Name()[0] != '.' {
			count++
		}
	}
	return count
}

func TestControllerSaveChunkedFileOutOfOrderAndResume(t *testing.T) {
	handlerA := newChunkTestHandler()
	handlerB := newChunkTestHandler()
	target := filepath.Join(t.TempDir(), "assembled.bin")
	uploadID := "resume-session"
	absTarget, err := filepath.Abs(target)
	require.NoError(t, err)
	stagingDir := chunkStagingDir(absTarget, uploadID)

	chunks := []string{"first-", "second-", "third"}
	headers := map[string]string{
		"X-Upload-ID":   uploadID,
		"X-Chunk-Total": "3",
	}
	headers["X-Chunk-Index"] = "2"
	postChunk(t, handlerA, target, "part-3-of-3.bin", []byte(chunks[2]), headers, nil)
	assert.NoFileExists(t, target)
	assert.DirExists(t, stagingDir)

	headers["X-Chunk-Index"] = "0"
	postChunk(t, handlerB, target, "part-1-of-3.bin", []byte(chunks[0]), headers, nil)
	postChunk(t, handlerB, target, "part-1-of-3.bin", []byte(chunks[0]), headers, nil)
	assert.NoFileExists(t, target)
	require.Equal(t, 2, countChunkFiles(t, stagingDir))

	headers["X-Chunk-Index"] = "1"
	postChunk(t, handlerB, target, "part-2-of-3.bin", []byte(chunks[1]), headers, nil)
	assertFileContent(t, target, chunks[0]+chunks[1]+chunks[2])
	assert.NoDirExists(t, stagingDir)
	assert.NoFileExists(t, stagingDir+".lock")
}

func TestControllerSaveChunkedFileConcurrent(t *testing.T) {
	handler := newChunkTestHandler()
	target := filepath.Join(t.TempDir(), "concurrent.bin")
	uploadID := "concurrent-session"
	const total = 12

	expected := ""
	for i := 0; i < total; i++ {
		expected += fmt.Sprintf("%04d", i)
	}
	var waitGroup sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		waitGroup.Add(1)
		go func(index int) {
			defer waitGroup.Done()
			body, contentType, err := createChunkBody(
				fmt.Sprintf("part-%d-of-%d.bin", index+1, total),
				[]byte(fmt.Sprintf("%04d", index)),
				nil,
			)
			if err != nil {
				errs <- err
				return
			}
			req := httptest.NewRequest(http.MethodPost, "/upload?target="+url.QueryEscape(target), body)
			req.Header.Set("Content-Type", contentType)
			req.Header.Set("X-Upload-ID", uploadID)
			req.Header.Set("X-Chunk-Index", strconv.Itoa(index))
			req.Header.Set("X-Chunk-Total", strconv.Itoa(total))
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, req)
			if recorder.Code != http.StatusOK {
				errs <- fmt.Errorf("chunk %d: status %d: %s", index, recorder.Code, recorder.Body.String())
			}
		}(i)
	}
	waitGroup.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assertFileContent(t, target, expected)
}

func TestControllerSaveChunkedFilesAreIsolated(t *testing.T) {
	handler := newChunkTestHandler()
	dir := t.TempDir()
	targetA := filepath.Join(dir, "a.bin")
	targetB := filepath.Join(dir, "b.bin")
	uploadID := "shared-id"

	for _, item := range []struct {
		target  string
		content string
	}{
		{target: targetA, content: "left"},
		{target: targetB, content: "right"},
	} {
		for index, chunk := range []string{item.content[:2], item.content[2:]} {
			headers := map[string]string{
				"X-Upload-ID":   uploadID,
				"X-Chunk-Index": strconv.Itoa(index),
				"X-Chunk-Total": "2",
			}
			postChunk(t, handler, item.target, "part.bin", []byte(chunk), headers, nil)
		}
	}
	assertFileContent(t, targetA, "left")
	assertFileContent(t, targetB, "right")
}

func TestControllerSaveChunkedFileByContentRange(t *testing.T) {
	handler := newChunkTestHandler()
	target := filepath.Join(t.TempDir(), "range.bin")
	uploadID := "range-session"

	parts := []struct {
		start, end int
		content    string
	}{
		{start: 4, end: 7, content: "efgh"},
		{start: 0, end: 3, content: "abcd"},
		{start: 8, end: 9, content: "ij"},
	}
	for _, part := range parts {
		headers := map[string]string{
			"X-Upload-ID":   uploadID,
			"Content-Range": fmt.Sprintf("bytes %d-%d/10", part.start, part.end),
		}
		postChunk(t, handler, target, "range.bin", []byte(part.content), headers, nil)
	}
	assertFileContent(t, target, "abcdefghij")
}

func TestControllerSaveChunkedFileFormMetadata(t *testing.T) {
	handler := newChunkTestHandler()
	target := filepath.Join(t.TempDir(), "form.bin")

	form := map[string]string{
		"upload_id":   "form-session",
		"chunk_index": "1",
		"chunk_total": "2",
	}
	postChunk(t, handler, target, "payload.bin", []byte("world"), nil, form)
	form["chunk_index"] = "0"
	postChunk(t, handler, target, "payload.bin", []byte("hello "), nil, form)
	assertFileContent(t, target, "hello world")
}

func TestControllerSaveChunkedFileDuplicateDuringFinalize(t *testing.T) {
	for iteration := 0; iteration < 5; iteration++ {
		handler := newChunkTestHandler()
		target := filepath.Join(t.TempDir(), "duplicate.bin")
		uploadID := "duplicate-session-" + strconv.Itoa(iteration)
		headers := map[string]string{
			"X-Upload-ID":   uploadID,
			"X-Chunk-Total": "3",
		}
		headers["X-Chunk-Index"] = "0"
		postChunk(t, handler, target, "part.bin", []byte("000"), headers, nil)
		headers["X-Chunk-Index"] = "1"
		postChunk(t, handler, target, "part.bin", []byte("111"), headers, nil)

		type request struct {
			index   int
			content string
		}
		requests := []request{{index: 2, content: "222"}, {index: 0, content: "000"}}
		bodies := make([]io.Reader, len(requests))
		contentTypes := make([]string, len(requests))
		for i, item := range requests {
			body, contentType, err := createChunkBody("part.bin", []byte(item.content), nil)
			require.NoError(t, err)
			bodies[i] = body
			contentTypes[i] = contentType
		}

		start := make(chan struct{})
		var waitGroup sync.WaitGroup
		errs := make(chan error, len(requests))
		for i, item := range requests {
			waitGroup.Add(1)
			go func(i int, item request) {
				defer waitGroup.Done()
				<-start
				req := httptest.NewRequest(http.MethodPost, "/upload?target="+url.QueryEscape(target), bodies[i])
				req.Header.Set("Content-Type", contentTypes[i])
				req.Header.Set("X-Upload-ID", uploadID)
				req.Header.Set("X-Chunk-Index", strconv.Itoa(item.index))
				req.Header.Set("X-Chunk-Total", "3")
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, req)
				if recorder.Code != http.StatusOK {
					errs <- fmt.Errorf("chunk %d: status %d: %s", item.index, recorder.Code, recorder.Body.String())
				}
			}(i, item)
		}
		close(start)
		waitGroup.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		assertFileContent(t, target, "000111222")
		absTarget, err := filepath.Abs(target)
		require.NoError(t, err)
		assert.NoDirExists(t, chunkStagingDir(absTarget, uploadID))
	}
}

func TestControllerSaveChunkedFileMultiplePartsSingleRequest(t *testing.T) {
	handler := newChunkTestHandler()
	target := filepath.Join(t.TempDir(), "multipart-chunks.bin")

	buffer := new(bytes.Buffer)
	writer := multipart.NewWriter(buffer)
	parts := []struct {
		filename string
		content  string
	}{
		{filename: "payload.part-3-of-3.bin", content: "C"},
		{filename: "payload.part-1-of-3.bin", content: "A"},
		{filename: "payload.part-2-of-3.bin", content: "B"},
	}
	for _, part := range parts {
		filePart, err := writer.CreateFormFile(fileKey, part.filename)
		require.NoError(t, err)
		_, err = filePart.Write([]byte(part.content))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())

	req := httptest.NewRequest(http.MethodPost, "/upload?target="+url.QueryEscape(target), buffer)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	assertFileContent(t, target, "ABC")
}

func TestControllerSaveChunkedFileMetadataFromFilename(t *testing.T) {
	handler := newChunkTestHandler()
	target := filepath.Join(t.TempDir(), "filename-metadata.bin")

	parts := []struct {
		filename string
		content  string
	}{
		{filename: "payload.chunk-2-of-3.bin", content: "B"},
		{filename: "payload.chunk-3-of-3.bin", content: "C"},
		{filename: "payload.chunk-1-of-3.bin", content: "A"},
	}
	for _, part := range parts {
		postChunk(t, handler, target, part.filename, []byte(part.content), nil, nil)
	}
	assertFileContent(t, target, "ABC")
}
