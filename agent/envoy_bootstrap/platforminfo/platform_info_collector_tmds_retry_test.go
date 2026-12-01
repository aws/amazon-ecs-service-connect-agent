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

// Tests for how TMDS requests are retried, timed out and logged.

import (
	"bytes"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-app-mesh-agent/agent/config"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// The production retry policies, saved by TestMain before it shortens them.
var productionTaskRetry, productionContainerRetry tmdsRetryPolicy

// TestMain shortens the TMDS retry backoffs for every test in the package, so
// tests that reach TMDS without newFakeTmds (and its fast settings) do not wait
// out the production backoffs. Attempt counts and budgets are unchanged.
func TestMain(m *testing.M) {
	productionTaskRetry, productionContainerRetry = tmdsTaskRetry, tmdsContainerRetry
	tmdsTaskRetry = tmdsRetryPolicy{backoffs: shortBackoffs(len(tmdsTaskRetry.backoffs)), budget: tmdsTaskRetry.budget}
	tmdsContainerRetry = tmdsRetryPolicy{backoffs: shortBackoffs(len(tmdsContainerRetry.backoffs)), budget: tmdsContainerRetry.budget}
	os.Exit(m.Run())
}

func shortBackoffs(n int) []time.Duration {
	backoffs := make([]time.Duration, n)
	for i := range backoffs {
		backoffs[i] = time.Millisecond
	}
	return backoffs
}

// The production budgets give every attempt its full timeout: /task gets 3
// attempts in 6.5s and the container endpoint 2 attempts in 4.1s.
func TestTmdsRetry_ProductionPoliciesFitEveryAttempt(t *testing.T) {
	assert.Equal(t, 2*time.Second, defaultTmdsAttemptTimeout)
	for _, tc := range []struct {
		name     string
		policy   tmdsRetryPolicy
		attempts int
		budget   time.Duration
	}{
		{"task", productionTaskRetry, 3, 6500 * time.Millisecond},
		{"container", productionContainerRetry, 2, 4100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.attempts, len(tc.policy.backoffs)+1)
			assert.Equal(t, tc.budget, tc.policy.budget)
			fullTime := time.Duration(tc.attempts) * defaultTmdsAttemptTimeout
			for _, backoff := range tc.policy.backoffs {
				fullTime += backoff
			}
			assert.GreaterOrEqual(t, tc.policy.budget, fullTime, "the budget must not shorten the last attempt")
		})
	}
}

// A body over maxTmdsBodyBytes fails with "response too large" after one
// attempt, instead of being cut and failing to parse on every attempt.
func TestTmdsRetry_OversizedBodyIsNotRetried(t *testing.T) {
	var buf bytes.Buffer
	captureLogs(t, &buf)

	oversized := `{"Limits": {"CPU": 2}, "Pad": "` + string(bytes.Repeat([]byte("x"), maxTmdsBodyBytes)) + `"}`
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(oversized)})
	mapping := runEcsPlatform(t, f)

	_, containerCalls, _ := f.counts()
	assert.Equal(t, 1, containerCalls)
	assert.Contains(t, buf.String(), "response too large")
	assert.NotContains(t, buf.String(), "unexpected end of JSON input")
	assert.NotContains(t, ecsInfo(t, mapping), ecsEnvoyContainerCpuLimit)
}

// A body of exactly maxTmdsBodyBytes is still accepted.
func TestTmdsRetry_BodyAtLimitIsAccepted(t *testing.T) {
	prefix, suffix := `{"Limits": {"CPU": 2, "Memory": 512}, "Pad": "`, `"}`
	atLimit := prefix + string(bytes.Repeat([]byte("x"), maxTmdsBodyBytes-len(prefix)-len(suffix))) + suffix
	assert.Equal(t, maxTmdsBodyBytes, len(atLimit))
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(atLimit)})
	mapping := runEcsPlatform(t, f)
	assert.Equal(t, "2", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
}

// TMDS requests carry the agent's standard User-Agent header.
func TestTmdsRetry_RequestsCarryAgentUserAgent(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	runEcsPlatform(t, f)
	assert.NotEmpty(t, f.userAgents)
	for _, userAgent := range f.userAgents {
		assert.Equal(t, config.APPNET_USER_AGENT, userAgent)
	}
}

var (
	status500 = tmdsResponse{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}
	status404 = tmdsResponse{status: http.StatusNotFound, body: ecsAgent404JSONStringBody}
	status429 = tmdsResponse{status: http.StatusTooManyRequests, body: tollbooth429PlainTextBody}
)

// captureLogs sends logrus output to buf for the duration of t.
func captureLogs(t *testing.T, buf *bytes.Buffer) {
	old := log.StandardLogger().Out
	log.SetOutput(buf)
	t.Cleanup(func() { log.SetOutput(old) })
}

func TestTmdsRetry_TaskEndpointRecoversAfterTransientFailures(t *testing.T) {
	for name, first := range map[string]tmdsResponse{"500": status500, "429": status429, "404": status404} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{first, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
			mapping := runEcsPlatform(t, f)

			taskCalls, _, _ := f.counts()
			assert.Equal(t, 2, taskCalls, "one failed attempt, one retry")
			assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
			assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:cluster/test", ecsInfo(t, mapping)[ecsClusterArnKey])
		})
	}
}

func TestTmdsRetry_ContainerEndpointRecoversAfterTransientFailures(t *testing.T) {
	for name, first := range map[string]tmdsResponse{"500": status500, "429": status429, "404": status404} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{first, ok(envoyContainerBody)})
			mapping := runEcsPlatform(t, f)

			_, containerCalls, _ := f.counts()
			assert.Equal(t, 2, containerCalls)
			assert.Equal(t, "2", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
			assert.Equal(t, "512", ecsInfo(t, mapping)[ecsEnvoyContainerMemoryLimit])
		})
	}
}

// A 4xx other than 429 and 404 cannot succeed on retry, so it is not retried.
func TestTmdsRetry_NonRetryableStatusIsNotRetried(t *testing.T) {
	for name, resp := range map[string]tmdsResponse{
		"400": {status: http.StatusBadRequest, body: `"bad request"`},
		"403": {status: http.StatusForbidden, body: `"forbidden"`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{resp, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{resp, ok(envoyContainerBody)})
			mapping := runEcsPlatform(t, f)

			taskCalls, containerCalls, _ := f.counts()
			assert.Equal(t, 1, taskCalls)
			assert.Equal(t, 1, containerCalls)
			assert.NotContains(t, mapping, supportedIPFamiliesKey)
			assert.NotContains(t, ecsInfo(t, mapping), ecsEnvoyContainerCpuLimit)
		})
	}
}

// A response that parses but lacks the fields the caller needs is retried.
func TestTmdsRetry_IncompleteResponsesAreRetried(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{ok(`{"Cluster": "c", "TaskARN": "t"}`), ok(awsvpcTaskIPv4Body)},
		[]tmdsResponse{ok(`{"Name": "envoy"}`), ok(envoyContainerBody)},
	)
	mapping := runEcsPlatform(t, f)

	taskCalls, containerCalls, _ := f.counts()
	assert.Equal(t, 2, taskCalls, "/task without Containers is retried")
	assert.Equal(t, 2, containerCalls, "container response without Limits is retried")
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
	assert.Equal(t, "2", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
}

// Retries are bounded: a persistently failing endpoint is tried a fixed number of
// times, and the fields from the other calls are kept.
func TestTmdsRetry_PersistentFailureIsBounded(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{status500})
	mapping := runEcsPlatform(t, f)

	_, containerCalls, _ := f.counts()
	assert.Equal(t, len(tmdsContainerRetry.backoffs)+1, containerCalls)
	info := ecsInfo(t, mapping)
	assert.NotContains(t, info, ecsEnvoyContainerCpuLimit)
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:task/test/abc", info[ecsTaskArnKey])
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
}

// When /task never returns Containers, the task fields from the last response
// are still used.
func TestTmdsRetry_TaskFieldsKeptFromIncompleteResponse(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(`{"Cluster": "c", "TaskARN": "t"}`)}, []tmdsResponse{ok(envoyContainerBody)})
	mapping := runEcsPlatform(t, f)

	taskCalls, _, _ := f.counts()
	assert.Equal(t, len(tmdsTaskRetry.backoffs)+1, taskCalls)
	info := ecsInfo(t, mapping)
	assert.Equal(t, "c", info[ecsClusterArnKey])
	assert.Equal(t, "t", info[ecsTaskArnKey])
	assert.NotContains(t, mapping, supportedIPFamiliesKey)
}

// hungFor is far longer than these tests take: without the attempt timeout, each
// request to a hung endpoint would block for a minute. The fake stops waiting as
// soon as the client gives up.
const hungFor = time.Minute

// A hung TMDS does not block bootstrap: each attempt has a timeout. The time
// limit is loose on purpose, so a loaded CI host does not fail the test; any
// result under it proves the attempts were cut off.
func TestTmdsRetry_HungEndpointTimesOut(t *testing.T) {
	hung := tmdsResponse{status: http.StatusOK, body: envoyContainerBody, delay: hungFor}
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{hung})

	start := time.Now()
	mapping := runEcsPlatform(t, f)
	elapsed := time.Since(start)

	assert.Less(t, elapsed, 10*time.Second, "attempt timeout must cut off the hung endpoint")
	_, containerCalls, _ := f.counts()
	assert.Equal(t, len(tmdsContainerRetry.backoffs)+1, containerCalls, "each attempt times out and the next one runs")
	assert.NotContains(t, ecsInfo(t, mapping), ecsEnvoyContainerCpuLimit)
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
}

// The total time spent on one TMDS endpoint is capped by the policy budget, even
// when the attempts and backoffs would add up to more.
// The test checks the attempt count and the log, not the elapsed time, so a
// loaded CI host does not fail it.
func TestTmdsRetry_CallBudgetCapsTotalTime(t *testing.T) {
	hung := tmdsResponse{status: http.StatusOK, body: envoyContainerBody, delay: hungFor}
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{hung})
	// After newFakeTmds, which installs the default fast test settings. 4 attempts
	// of 100ms plus 3 backoffs of 50ms need 550ms; the 250ms budget allows 2.
	backoffs := []time.Duration{50 * time.Millisecond, 50 * time.Millisecond, 50 * time.Millisecond}
	setTmdsRetryForTest(t, 100*time.Millisecond, backoffs, 250*time.Millisecond)

	var buf bytes.Buffer
	captureLogs(t, &buf)

	start := time.Now()
	runEcsPlatform(t, f)
	assert.Less(t, time.Since(start), 5*time.Second, "backstop only")

	_, containerCalls, _ := f.counts()
	assert.Less(t, containerCalls, len(backoffs)+1, "the budget stops the attempts before all of them run")
	assert.Contains(t, buf.String(), "time budget used")
}

// Failed attempts log the status code and the (truncated) body, so the cause
// can be read from the agent log.
func TestTmdsRetry_FailuresLogStatusAndBody(t *testing.T) {
	var buf bytes.Buffer
	captureLogs(t, &buf)

	f := newFakeTmds(t, []tmdsResponse{status429, ok(awsvpcTaskIPv4Body)}, []tmdsResponse{status500, ok(envoyContainerBody)})
	runEcsPlatform(t, f)

	out := buf.String()
	assert.Contains(t, out, "status 429")
	assert.Contains(t, out, "You have reached maximum request limit.")
	assert.Contains(t, out, "status 500")
	assert.Contains(t, out, "unable to generate metadata for container")
	assert.Contains(t, out, "attempt 1/")
}

func TestTmdsRetry_LongBodiesAreTruncatedInLogs(t *testing.T) {
	var buf bytes.Buffer
	captureLogs(t, &buf)

	long := bytes.Repeat([]byte("x"), 10*maxLoggedBodyBytes)
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{{status: http.StatusInternalServerError, body: string(long)}})
	runEcsPlatform(t, f)

	assert.NotContains(t, buf.String(), string(long[:2*maxLoggedBodyBytes]))
}
