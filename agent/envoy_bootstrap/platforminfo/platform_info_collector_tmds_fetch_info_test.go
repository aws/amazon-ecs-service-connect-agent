// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"). You may
// not use this file except in compliance with the License. A copy of the
// License is located at
//
//	http://aws.amazon.com/apache2.0/
//
// or in the "license" file accompanying this file. This file is distributed
// on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing
// permissions and limitations under the License.

package platforminfo

// Tests for the tmdsFetchInfo entry, which reports how each TMDS fetch went
// (attempts, time spent, error classes) in the node metadata.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"
)

// runEcsPlatformFetchInfo is runEcsPlatform that also returns the
// tmdsFetchInfo entries.
func runEcsPlatformFetchInfo(t *testing.T, f *fakeTmds) (map[string]interface{}, []interface{}) {
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())
	mapping := make(map[string]interface{})
	return mapping, buildMetadataForEcsPlatform(mapping)
}

// fetchInfoOf runs the ECS platform build against f and returns only the
// tmdsFetchInfo entries.
func fetchInfoOf(t *testing.T, f *fakeTmds) []map[string]interface{} {
	_, raw := runEcsPlatformFetchInfo(t, f)
	return tmdsFetchInfo(t, raw)
}

// tmdsFetchInfo converts the tmdsFetchInfo entries, failing the test if they
// have the wrong types for structpb.
func tmdsFetchInfo(t *testing.T, raw []interface{}) []map[string]interface{} {
	if raw == nil {
		return nil
	}
	entries := make([]map[string]interface{}, 0, len(raw))
	for _, item := range raw {
		entry, isMap := item.(map[string]interface{})
		if !assert.True(t, isMap, "tmdsFetchInfo entry must be a map: %T", item) {
			t.FailNow()
		}
		entries = append(entries, entry)
	}
	return entries
}

// entryFor returns the entry for endpoint, or nil.
func entryFor(entries []map[string]interface{}, endpoint string) map[string]interface{} {
	for _, entry := range entries {
		if entry["endpoint"] == endpoint {
			return entry
		}
	}
	return nil
}

// Healthy TMDS: both endpoints are reported with outcome "ok", one attempt and
// no errors, so healthy-path timing is visible too.
func TestTmdsFetchInfo_HealthyTmdsReportsBothEndpoints(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	_, fetchInfo := runEcsPlatformFetchInfo(t, f)

	entries := tmdsFetchInfo(t, fetchInfo)
	if !assert.Len(t, entries, 2) {
		return
	}
	for i, endpoint := range []string{"task", "container"} {
		assert.Equal(t, endpoint, entries[i]["endpoint"])
		assert.Equal(t, "ok", entries[i]["outcome"])
		assert.Equal(t, 1, entries[i]["attempts"])
		assert.Equal(t, []interface{}{}, entries[i]["errors"])
		_, isInt := entries[i]["durationMs"].(int64)
		assert.True(t, isInt, "durationMs is an int64: %T", entries[i]["durationMs"])
	}
}

// No TMDS URI (or not on ECS): TMDS is not called, so there is no key.
func TestTmdsFetchInfo_NoTmdsUriAddsNoKey(t *testing.T) {
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	mapping := make(map[string]interface{})
	assert.Nil(t, buildMetadataForEcsPlatform(mapping))

	md, err := BuildMetadata()
	assert.NoError(t, err)
	assert.NotContains(t, *md, diagnosticNamespace)
}

// BuildMetadata writes tmdsFetchInfo in its own diagnosticInfo namespace, not
// in platformInfo or ecsPlatformInfo.
func TestTmdsFetchInfo_IsInDiagnosticNamespace(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())

	md, err := BuildMetadata()
	if !assert.NoError(t, err) {
		return
	}
	diagnostics, isMap := (*md)[diagnosticNamespace].(map[string]interface{})
	if !assert.True(t, isMap, "diagnosticInfo missing: %v", *md) {
		return
	}
	raw, _ := diagnostics[tmdsFetchInfoKey].([]interface{})
	assert.Len(t, tmdsFetchInfo(t, raw), 2)

	platformInfo, _ := (*md)[metadataNamespace].(map[string]interface{})
	assert.NotContains(t, platformInfo, tmdsFetchInfoKey)
	assert.NotContains(t, ecsInfo(t, platformInfo), tmdsFetchInfoKey)
}

// ok and recovered entries have no stopReason.
func TestTmdsFetchInfo_NoStopReasonOnSuccess(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{status500, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	_, fetchInfo := runEcsPlatformFetchInfo(t, f)
	for _, entry := range tmdsFetchInfo(t, fetchInfo) {
		assert.NotContains(t, entry, "stopReason", "endpoint %v", entry["endpoint"])
	}
}

// stopReason says why the retries stopped.
func TestTmdsFetchInfo_StopReason(t *testing.T) {
	t.Run("attempts used", func(t *testing.T) {
		f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{status500})
		entry := entryFor(fetchInfoOf(t, f), "container")
		assert.Equal(t, "attempts used", entry["stopReason"])
	})
	t.Run("not retryable", func(t *testing.T) {
		f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{{status: http.StatusBadRequest, body: `"bad"`}})
		entry := entryFor(fetchInfoOf(t, f), "container")
		assert.Equal(t, "not retryable", entry["stopReason"])
	})
	t.Run("hung endpoint uses every attempt", func(t *testing.T) {
		hung := tmdsResponse{status: http.StatusOK, body: envoyContainerBody, delay: hungFor}
		f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{hung})
		entry := entryFor(fetchInfoOf(t, f), "container")
		attempts := len(tmdsContainerRetry.backoffs) + 1
		assert.Equal(t, "failed", entry["outcome"])
		assert.Equal(t, attempts, entry["attempts"])
		errs, _ := entry["errors"].([]interface{})
		assert.Len(t, errs, attempts)
		for _, e := range errs {
			assert.Equal(t, "timeout", e)
		}
		assert.Equal(t, "attempts used", entry["stopReason"])
	})
}

// A retry that recovers is reported, with the attempt count, the time spent and
// the error class of each failed attempt.
func TestTmdsFetchInfo_RecoveredRetryIsReported(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{status500, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	mapping, fetchInfo := runEcsPlatformFetchInfo(t, f)

	entries := tmdsFetchInfo(t, fetchInfo)
	assert.Equal(t, "ok", entryFor(entries, "container")["outcome"])
	entry := entryFor(entries, "task")
	if !assert.NotNil(t, entry) {
		return
	}
	assert.Equal(t, "recovered", entry["outcome"])
	assert.Equal(t, 2, entry["attempts"])
	assert.Equal(t, []interface{}{"status 500"}, entry["errors"])
	durationMs, isInt := entry["durationMs"].(int64)
	assert.True(t, isInt, "durationMs is an int64: %T", entry["durationMs"])
	assert.GreaterOrEqual(t, durationMs, int64(0))
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
}

// A failure after all attempts is reported with one error class per attempt.
func TestTmdsFetchInfo_PersistentFailureIsReported(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{status500})
	_, fetchInfo := runEcsPlatformFetchInfo(t, f)

	entry := entryFor(tmdsFetchInfo(t, fetchInfo), "container")
	if !assert.NotNil(t, entry) {
		return
	}
	attempts := len(tmdsContainerRetry.backoffs) + 1
	assert.Equal(t, "failed", entry["outcome"])
	assert.Equal(t, attempts, entry["attempts"])
	errs, _ := entry["errors"].([]interface{})
	assert.Len(t, errs, attempts)
	for _, e := range errs {
		assert.Equal(t, "status 500", e)
	}
}

// Both endpoints are reported, /task first.
func TestTmdsFetchInfo_BothEndpointsReportedInOrder(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{status429, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{status404, ok(envoyContainerBody)})
	_, fetchInfo := runEcsPlatformFetchInfo(t, f)

	entries := tmdsFetchInfo(t, fetchInfo)
	if !assert.Len(t, entries, 2) {
		return
	}
	assert.Equal(t, "task", entries[0]["endpoint"])
	assert.Equal(t, []interface{}{"status 429"}, entries[0]["errors"])
	assert.Equal(t, "container", entries[1]["endpoint"])
	assert.Equal(t, []interface{}{"status 404"}, entries[1]["errors"])
}

// Each kind of failed attempt gets a short, fixed error class: no response
// bodies and no URIs, so the node metadata stays small.
func TestTmdsFetchInfo_ErrorClasses(t *testing.T) {
	// Marks a case that uses every attempt allowed by the policy in effect.
	const allAttempts = -1
	oversized := `{"Limits": {}, "Pad": "` + string(make([]byte, maxTmdsBodyBytes)) + `"}`
	for _, tc := range []struct {
		name      string
		container tmdsResponse
		class     string
		attempts  int
	}{
		{"timeout", tmdsResponse{status: http.StatusOK, body: envoyContainerBody, delay: hungFor}, "timeout", allAttempts},
		{"status", status500, "status 500", allAttempts},
		{"non-retryable status", tmdsResponse{status: http.StatusBadRequest, body: `"bad"`}, "status 400", 1},
		{"parse error", ok("not json"), "parse error", allAttempts},
		{"JSON null", ok("null"), "parse error", allAttempts},
		// The container response without Limits is not used, so this is "failed",
		// not "incomplete".
		{"missing Limits", ok(`{"Name": "envoy"}`), "missing Limits", allAttempts},
		{"response too large", ok(oversized), "response too large", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{tc.container})
			_, fetchInfo := runEcsPlatformFetchInfo(t, f)

			entry := entryFor(tmdsFetchInfo(t, fetchInfo), "container")
			if !assert.NotNil(t, entry) {
				return
			}
			assert.Equal(t, "failed", entry["outcome"])
			attempts := tc.attempts
			if attempts == allAttempts {
				attempts = len(tmdsContainerRetry.backoffs) + 1
			}
			assert.Equal(t, attempts, entry["attempts"])
			errs, _ := entry["errors"].([]interface{})
			assert.Len(t, errs, attempts, "one error class per failed attempt")
			if assert.NotEmpty(t, errs) {
				assert.Equal(t, tc.class, errs[0])
			}
		})
	}
}

// /task without Containers on every attempt: the task fields are still used, so
// the outcome is "incomplete", not "failed".
func TestTmdsFetchInfo_TaskWithoutContainersIsIncomplete(t *testing.T) {
	incomplete := ok(`{"Cluster": "c", "TaskARN": "t"}`)
	f := newFakeTmds(t, []tmdsResponse{incomplete}, []tmdsResponse{ok(envoyContainerBody)})
	mapping, fetchInfo := runEcsPlatformFetchInfo(t, f)

	assert.Equal(t, "c", ecsInfo(t, mapping)[ecsClusterArnKey], "task fields are used")
	entry := entryFor(tmdsFetchInfo(t, fetchInfo), "task")
	if !assert.NotNil(t, entry) {
		return
	}
	assert.Equal(t, "incomplete", entry["outcome"])
	assert.Equal(t, "attempts used", entry["stopReason"])
	errs, _ := entry["errors"].([]interface{})
	if assert.NotEmpty(t, errs) {
		assert.Equal(t, "missing Containers", errs[0])
	}
}

func TestTmdsFetchInfo_ConnectionRefusedClass(t *testing.T) {
	// Nothing can listen on port 1 without root, so the connection is reliably
	// refused. (A closed test server's port could be taken by another process.)
	uri := "http://127.0.0.1:1"

	isolateEnv(t)
	setTmdsRetryForTest(t, defaultTmdsAttemptTimeout, shortBackoffs(1))
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, uri)
	mapping := make(map[string]interface{})
	fetchInfo := buildMetadataForEcsPlatform(mapping)

	entries := tmdsFetchInfo(t, fetchInfo)
	assert.Len(t, entries, 2)
	for _, entry := range entries {
		assert.Equal(t, "failed", entry["outcome"])
		assert.Equal(t, []interface{}{"connection refused", "connection refused"}, entry["errors"])
	}
}

// The entries survive conversion to the Envoy node metadata struct, which only
// accepts JSON-like Go types.
func TestTmdsFetchInfo_ConvertsToNodeMetadata(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{status500, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{status500})
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())
	md, err := BuildMetadata()
	if !assert.NoError(t, err) {
		return
	}

	node, err := structpb.NewStruct(*md)
	if !assert.NoError(t, err) {
		return
	}
	diagnostics := node.Fields[diagnosticNamespace].GetStructValue()
	entries := diagnostics.Fields[tmdsFetchInfoKey].GetListValue().GetValues()
	assert.Len(t, entries, 2)
	assert.Equal(t, "task", entries[0].GetStructValue().Fields["endpoint"].GetStringValue())
	assert.Equal(t, float64(2), entries[0].GetStructValue().Fields["attempts"].GetNumberValue())
}

// App Mesh-shaped host-mode task with healthy TMDS: an empty
// supportedIPFamilies is not a retry or a failure, so /task reports "ok".
func TestTmdsFetchInfo_HostModeEmptyIPFamiliesIsOk(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(ec2HostModeTaskBody)}, []tmdsResponse{ok(ec2ContainerBody)})
	_, fetchInfo := runEcsPlatformFetchInfo(t, f)
	task := entryFor(tmdsFetchInfo(t, fetchInfo), "task")
	if assert.NotNil(t, task) {
		assert.Equal(t, "ok", task["outcome"])
		assert.Equal(t, 1, task["attempts"])
	}
}

// A TMDS URI that cannot be made into a request is reported as "request build
// error" and not retried.
func TestTmdsFetchInfo_RequestBuildErrorClass(t *testing.T) {
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, "http://[::1")
	mapping := make(map[string]interface{})
	fetchInfo := buildMetadataForEcsPlatform(mapping)

	entries := tmdsFetchInfo(t, fetchInfo)
	assert.Len(t, entries, 2)
	for _, entry := range entries {
		assert.Equal(t, "failed", entry["outcome"])
		assert.Equal(t, 1, entry["attempts"])
		assert.Equal(t, []interface{}{"request build error"}, entry["errors"])
		assert.Equal(t, "not retryable", entry["stopReason"])
	}
}

// A server that closes the connection without answering is reported as
// "connection closed".
func TestTmdsFetchInfo_ConnectionClosedClass(t *testing.T) {
	setTmdsRetryForTest(t, defaultTmdsAttemptTimeout, shortBackoffs(1))
	closer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}))
	t.Cleanup(closer.Close)

	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, closer.URL)
	mapping := make(map[string]interface{})
	fetchInfo := buildMetadataForEcsPlatform(mapping)

	entry := entryFor(tmdsFetchInfo(t, fetchInfo), "container")
	if assert.NotNil(t, entry) {
		errs, _ := entry["errors"].([]interface{})
		if assert.NotEmpty(t, errs) {
			assert.Equal(t, "connection closed", errs[0])
		}
	}
}

// tmdsErrorClass maps transport errors, as the HTTP client wraps them, to
// their classes.
func TestTmdsErrorClass_TransportErrors(t *testing.T) {
	wrap := func(err error) error {
		return &url.Error{Op: "Get", URL: "http://tmds", Err: &net.OpError{Op: "read", Net: "tcp", Err: err}}
	}
	for _, tc := range []struct {
		err   error
		class string
	}{
		{wrap(os.NewSyscallError("connect", syscall.ECONNREFUSED)), "connection refused"},
		{wrap(os.NewSyscallError("read", syscall.ECONNRESET)), "connection reset"},
		{&url.Error{Op: "Get", URL: "http://tmds", Err: io.EOF}, "connection closed"},
		{&url.Error{Op: "Get", URL: "http://tmds", Err: io.ErrUnexpectedEOF}, "connection closed"},
		{fmt.Errorf("wrapped: %w", errors.New("something else")), "transport error"},
		{&tmdsAttemptError{class: "status 503", err: errors.New("status 503")}, "status 503"},
	} {
		assert.Equal(t, tc.class, tmdsErrorClass(tc.err), "%v", tc.err)
	}
}

// TMDS sends the headers and part of the body, then stalls until the attempt
// times out. That is a timeout, not a read error.
func TestTmdsFetchInfo_StalledBodyIsTimeout(t *testing.T) {
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"Limits": `))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(stall.Close)

	isolateEnv(t)
	setTmdsRetryForTest(t, 100*time.Millisecond, shortBackoffs(1))
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, stall.URL)
	mapping := make(map[string]interface{})
	fetchInfo := buildMetadataForEcsPlatform(mapping)

	entry := entryFor(tmdsFetchInfo(t, fetchInfo), "container")
	if assert.NotNil(t, entry) {
		assert.Equal(t, "failed", entry["outcome"])
		assert.Equal(t, []interface{}{"timeout", "timeout"}, entry["errors"])
	}
}

// A connection that TMDS closes partway through the body is reported as
// "connection closed", the same class as a close before the response.
func TestTmdsFetchInfo_TruncatedBodyIsConnectionClosed(t *testing.T) {
	truncate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"Limits": `))
	}))
	t.Cleanup(truncate.Close)

	isolateEnv(t)
	setTmdsRetryForTest(t, time.Second, shortBackoffs(1))
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, truncate.URL)
	mapping := make(map[string]interface{})
	fetchInfo := buildMetadataForEcsPlatform(mapping)

	entry := entryFor(tmdsFetchInfo(t, fetchInfo), "container")
	if assert.NotNil(t, entry) {
		assert.Equal(t, "failed", entry["outcome"])
		assert.Equal(t, []interface{}{"connection closed", "connection closed"}, entry["errors"])
	}
}
