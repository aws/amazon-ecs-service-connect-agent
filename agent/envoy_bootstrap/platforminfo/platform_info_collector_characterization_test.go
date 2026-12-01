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

// Characterization tests for the ECS platform-info collection path
// (buildMetadataForEcsPlatform and the three TMDS v4 calls it makes).
//
// These tests pin the CURRENT behavior of the code, including behavior that is
// believed to be a bug, so that a later fix can be made safely and its effect
// is visible as a deliberate test change. Tests whose name ends in
// _CurrentBehavior pin behavior we expect to change; each carries a TODO that
// describes the desired behavior.
//
// buildMetadataForEcsPlatform makes two TMDS calls, each retried on failure:
//   1. GET <uri>/task -> Cluster, TaskARN, AvailabilityZone, AvailabilityZoneID,
//                        and Containers[].Networks[] -> supportedIPFamilies
//   2. GET <uri>      -> Limits.CPU / Limits.Memory of the envoy container

import (
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

const (
	// The path under which the fake TMDS serves the v4 endpoint for "this" container.
	fakeTmdsContainerPath = "/v4/0123456789abcdef-1234567890"

	// A healthy awsvpc /task response, IPv4 only, envoy first.
	awsvpcTaskIPv4Body = `{
		"Cluster": "arn:aws:ecs:us-west-2:111122223333:cluster/test",
		"TaskARN": "arn:aws:ecs:us-west-2:111122223333:task/test/abc",
		"AvailabilityZone": "us-west-2a",
		"AvailabilityZoneID": "usw2-az1",
		"Containers": [
			{"Name": "ecs-service-connect-abc", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.1.10"]}]},
			{"Name": "app", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.1.10"]}]}
		]}`

	// A healthy container (call 2) response.
	envoyContainerBody = `{"Name": "ecs-service-connect-abc", "Limits": {"CPU": 2, "Memory": 512}}`

	// Error bodies as the ECS agent TMDS handlers write them: a JSON *string*,
	// not a JSON object (utils.WriteJSONResponse with a string message).
	ecsAgent404JSONStringBody = `"V4 container metadata handler: unable to get container ID from request: unable to get docker ID from v3 endpoint ID: 0a1b2c3d-1111-2222-3333-444455556666"`
	ecsAgent500JSONStringBody = `"V4 container metadata handler: unable to generate metadata for container"`
	// tollbooth rate-limiter rejection: plain text, not JSON at all.
	tollbooth429PlainTextBody = "You have reached maximum request limit."
)

// tmdsResponse is a canned response served by fakeTmds.
type tmdsResponse struct {
	status int
	body   string
	delay  time.Duration
}

func ok(body string) tmdsResponse { return tmdsResponse{status: http.StatusOK, body: body} }

// fakeTmds is a TMDS v4 stand-in that serves a sequence of responses for the
// container endpoint and for the /task endpoint. The last response in a
// sequence repeats. It counts requests so tests can assert on the call pattern.
type fakeTmds struct {
	containerPath  string
	mu             sync.Mutex
	task           []tmdsResponse
	container      []tmdsResponse
	taskCalls      int
	containerCalls int
	otherCalls     int
	userAgents     []string
	srv            *httptest.Server
}

func newFakeTmds(t *testing.T, task []tmdsResponse, container []tmdsResponse) *fakeTmds {
	return newFakeTmdsAt(t, fakeTmdsContainerPath, task, container)
}

// newFakeTmdsAt serves the container endpoint at containerPath (e.g. a /v3/... or
// /v4/... path) and the task endpoint at containerPath + "/task".
func newFakeTmdsAt(t *testing.T, containerPath string, task []tmdsResponse, container []tmdsResponse) *fakeTmds {
	// Keep retries fast in tests; individual tests can override after this call.
	setTmdsRetryForTest(t, 150*time.Millisecond, []time.Duration{5 * time.Millisecond, 5 * time.Millisecond}, 2*time.Second)
	f := &fakeTmds{containerPath: containerPath, task: task, container: container}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTmds) handle(w http.ResponseWriter, r *http.Request) {
	var resp tmdsResponse
	f.mu.Lock()
	f.userAgents = append(f.userAgents, r.UserAgent())
	switch r.URL.Path {
	case f.containerPath + ecsContainerMetadataTaskPath:
		resp = pick(f.task, f.taskCalls)
		f.taskCalls++
	case f.containerPath:
		resp = pick(f.container, f.containerCalls)
		f.containerCalls++
	default:
		f.otherCalls++
		resp = tmdsResponse{status: http.StatusNotFound, body: "404 page not found"}
	}
	f.mu.Unlock()
	if resp.delay > 0 {
		// Stop waiting when the client gives up, so server shutdown does not
		// wait out the delay of a request that already timed out.
		timer := time.NewTimer(resp.delay)
		defer timer.Stop()
		select {
		case <-r.Context().Done():
			return
		case <-timer.C:
		}
	}
	w.WriteHeader(resp.status)
	w.Write([]byte(resp.body))
}

// setTmdsRetryForTest overrides the TMDS retry settings of both endpoints for
// the duration of t.
func setTmdsRetryForTest(t *testing.T, attemptTimeout time.Duration, backoffs []time.Duration, callBudget time.Duration) {
	oldTimeout, oldTask, oldContainer := tmdsAttemptTimeout, tmdsTaskRetry, tmdsContainerRetry
	policy := tmdsRetryPolicy{backoffs: backoffs, budget: callBudget}
	tmdsAttemptTimeout, tmdsTaskRetry, tmdsContainerRetry = attemptTimeout, policy, policy
	t.Cleanup(func() { tmdsAttemptTimeout, tmdsTaskRetry, tmdsContainerRetry = oldTimeout, oldTask, oldContainer })
}

func pick(seq []tmdsResponse, i int) tmdsResponse {
	if len(seq) == 0 {
		return tmdsResponse{status: http.StatusNotFound, body: "404 page not found"}
	}
	if i >= len(seq) {
		return seq[len(seq)-1]
	}
	return seq[i]
}

func (f *fakeTmds) uri() string { return f.srv.URL + f.containerPath }

func (f *fakeTmds) counts() (task, container, other int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.taskCalls, f.containerCalls, f.otherCalls
}

// isolateEnv unsets every env var the collector reads, restoring them after the
// test. It does not use setup()/os.Clearenv, which also clears PATH.
func isolateEnv(t *testing.T) {
	for _, k := range []string{
		ecsExecutionEnvVar, ecsContainerMetadataUriEnv, ecsContainerMetadataUriV4Env,
		ecsContainerInstanceArnEnvVar, k8sVersionEnvVar, podUidEnvVar, appMeshControllerVersionEnvVar,
		ec2MetadataUriEnvForTesting, "APPNET_CONTAINER_IP_MAPPING", "APPNET_FIPS_MODE_ENABLED",
	} {
		t.Setenv(k, "") // registers restore of the previous value
		os.Unsetenv(k)
	}
}

// runEcsPlatform runs buildMetadataForEcsPlatform against the fake with the V4 env var set.
func runEcsPlatform(t *testing.T, f *fakeTmds) map[string]interface{} {
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())
	mapping := make(map[string]interface{})
	buildMetadataForEcsPlatform(mapping)
	return mapping
}

func ecsInfo(t *testing.T, mapping map[string]interface{}) map[string]interface{} {
	info, isMap := mapping[ecsPlatformInfoKey].(map[string]interface{})
	if !assert.True(t, isMap, "ecsPlatformInfo missing from mapping: %v", mapping) {
		t.FailNow()
	}
	return info
}

// awsvpcTaskBody builds a /task body with the given containers JSON array.
func awsvpcTaskBody(containersJSON string) string {
	return `{"Cluster": "TestCluster", "TaskARN": "TestTask", "AvailabilityZone": "us-west-2d",
		"AvailabilityZoneID": "usw2-az4", "Containers": ` + containersJSON + `}`
}

// ---------------------------------------------------------------------------
// buildMetadataForEcsPlatform end-to-end
// ---------------------------------------------------------------------------

func TestBuildMetadataForEcsPlatform_EndToEnd_AllCallsSucceed(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	mapping := runEcsPlatform(t, f)

	assert.Equal(t, "us-west-2a", mapping[AvailabilityZoneKey])
	assert.Equal(t, "usw2-az1", mapping[AvailabilityZoneIDKey])
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])

	info := ecsInfo(t, mapping)
	assert.Equal(t, map[string]interface{}{
		ecsLaunchTypeKey:             "AWS_ECS_EC2",
		ecsClusterArnKey:             "arn:aws:ecs:us-west-2:111122223333:cluster/test",
		ecsTaskArnKey:                "arn:aws:ecs:us-west-2:111122223333:task/test/abc",
		ecsEnvoyContainerCpuLimit:    "2",
		ecsEnvoyContainerMemoryLimit: "512",
	}, info, "AZ/AZID are moved from ecsPlatformInfo to the top-level mapping")
}

// Call pattern: /task is fetched once and reused for supportedIPFamilies, and
// the container endpoint once.
func TestBuildMetadataForEcsPlatform_TaskFetchedOnce(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	runEcsPlatform(t, f)

	taskCalls, containerCalls, otherCalls := f.counts()
	assert.Equal(t, 1, taskCalls, "/task is fetched once and reused for supportedIPFamilies")
	assert.Equal(t, 1, containerCalls)
	assert.Equal(t, 0, otherCalls)
}

func TestBuildMetadataForEcsPlatform_NoLaunchType_MakesNoCalls(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	isolateEnv(t)
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())
	mapping := make(map[string]interface{})
	buildMetadataForEcsPlatform(mapping)

	assert.Empty(t, mapping)
	taskCalls, containerCalls, _ := f.counts()
	assert.Equal(t, 0, taskCalls)
	assert.Equal(t, 0, containerCalls)
}

func TestBuildMetadataForEcsPlatform_NoMetadataUri_OnlyLaunchType(t *testing.T) {
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	mapping := make(map[string]interface{})
	buildMetadataForEcsPlatform(mapping)

	assert.Equal(t, map[string]interface{}{
		ecsPlatformInfoKey: map[string]interface{}{ecsLaunchTypeKey: "AWS_ECS_EC2"},
	}, mapping)
}

func TestBuildMetadataForEcsPlatform_PrefersV4UriOverV3(t *testing.T) {
	v4 := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	v3 := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, v4.uri())
	t.Setenv(ecsContainerMetadataUriEnv, v3.uri())
	buildMetadataForEcsPlatform(make(map[string]interface{}))

	v4Task, v4Container, _ := v4.counts()
	v3Task, v3Container, _ := v3.counts()
	assert.Equal(t, 2, v4Task+v4Container)
	assert.Equal(t, 0, v3Task+v3Container)
}

// Envoy still gets cluster / task ARN / AZ / IP families when the container
// endpoint keeps failing: only CPU/Memory are missing.
func TestBuildMetadataForEcsPlatform_ContainerEndpointFails_TaskFieldsKept(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body)},
		[]tmdsResponse{{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}},
	)
	mapping := runEcsPlatform(t, f)

	info := ecsInfo(t, mapping)
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:cluster/test", info[ecsClusterArnKey])
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:task/test/abc", info[ecsTaskArnKey])
	assert.Equal(t, "us-west-2a", mapping[AvailabilityZoneKey])
	assert.Equal(t, "usw2-az1", mapping[AvailabilityZoneIDKey])
	assert.NotContains(t, info, ecsEnvoyContainerCpuLimit)
	assert.NotContains(t, info, ecsEnvoyContainerMemoryLimit)
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])

	// And through the public entry point, with a fresh fake serving the same
	// sequence, BuildMetadata still returns no error.
	fresh := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body)},
		[]tmdsResponse{{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}},
	)
	t.Setenv(ecsContainerMetadataUriV4Env, fresh.uri())
	md, err := BuildMetadata()
	assert.Nil(t, err)
	assert.Contains(t, *md, metadataNamespace)
}

// /task is fetched once, so a /task endpoint that fails after the first response
// cannot produce a node with a cluster/task ARN but no supportedIPFamilies.
func TestBuildMetadataForEcsPlatform_TaskEndpointFlaps_NoPartialNode(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body), {status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}},
		[]tmdsResponse{ok(envoyContainerBody)},
	)
	mapping := runEcsPlatform(t, f)

	info := ecsInfo(t, mapping)
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:cluster/test", info[ecsClusterArnKey])
	assert.Equal(t, "2", info[ecsEnvoyContainerCpuLimit])
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
	taskCalls, _, _ := f.counts()
	assert.Equal(t, 1, taskCalls)
}

// A slow but finite response (300ms, under the production attempt timeout) is
// still used. TestTmdsRetry_HungEndpointTimesOut covers responses that never come.
func TestBuildMetadataForEcsPlatform_SlowButFiniteResponseIsUsed(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body)},
		[]tmdsResponse{{status: http.StatusOK, body: envoyContainerBody, delay: 300 * time.Millisecond}},
	)
	// Use the production attempt timeout for this test.
	setTmdsRetryForTest(t, defaultTmdsAttemptTimeout, tmdsTaskRetry.backoffs, 2*time.Second)
	assert.Greater(t, defaultTmdsAttemptTimeout, 300*time.Millisecond)
	mapping := runEcsPlatform(t, f)
	assert.Equal(t, "2", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
}

// Transient failures are retried, and the later successful response is used.
func TestBuildMetadataForEcsPlatform_RetriesTransientFailures(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{
			{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody},
			{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody},
			ok(awsvpcTaskIPv4Body),
		},
		[]tmdsResponse{{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}, ok(envoyContainerBody)},
	)
	mapping := runEcsPlatform(t, f)

	taskCalls, containerCalls, _ := f.counts()
	assert.Equal(t, 3, taskCalls)
	assert.Equal(t, 2, containerCalls)
	info := ecsInfo(t, mapping)
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:cluster/test", info[ecsClusterArnKey])
	assert.Equal(t, "2", info[ecsEnvoyContainerCpuLimit])
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
}

// ---------------------------------------------------------------------------
// Non-200 responses for each of the three calls
// ---------------------------------------------------------------------------

var non200Cases = []struct {
	name   string
	status int
	body   string
}{
	{"404_JSONStringBody", http.StatusNotFound, ecsAgent404JSONStringBody},
	{"500_JSONStringBody", http.StatusInternalServerError, ecsAgent500JSONStringBody},
	{"429_PlainTextBody", http.StatusTooManyRequests, tollbooth429PlainTextBody},
}

// /task (getEcsContainerMetadata): non-200 responses are rejected, retried, and
// in the end no task fields are set.
func TestGetEcsContainerMetadata_Non200(t *testing.T) {
	for _, tc := range non200Cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{{status: tc.status, body: tc.body}}, nil)
			ecsMetadata := map[string]interface{}{}
			getEcsContainerMetadata(f.uri()+ecsContainerMetadataTaskPath, ecsMetadata)
			assert.Empty(t, ecsMetadata)
		})
	}
}

// Container endpoint (getEcsEnvoyContainerMetadata): non-200 responses are rejected.
func TestGetEcsEnvoyContainerMetadata_Non200(t *testing.T) {
	for _, tc := range non200Cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTmds(t, nil, []tmdsResponse{{status: tc.status, body: tc.body}})
			ecsMetadata := map[string]interface{}{}
			assert.NotPanics(t, func() { getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata) })
			assert.Empty(t, ecsMetadata)
		})
	}
}

// supportedIPFamilies: a /task that only returns non-200s -> "".
func TestGetEcsContainerSupportedIPFamilies_Non200(t *testing.T) {
	for _, tc := range non200Cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{{status: tc.status, body: tc.body}}, nil)
			assert.Equal(t, "", supportedIPFamiliesFromUri(f.uri()+ecsContainerMetadataTaskPath))
		})
	}
}

// The status code is checked: a non-200 whose body happens to be a JSON object
// is not treated as metadata.
func TestGetEcsContainerMetadata_Non200WithJSONObjectBodyIsRejected(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{{status: http.StatusInternalServerError, body: `{"Cluster": "FromAnErrorBody"}`}}, nil)
	ecsMetadata := map[string]interface{}{}
	getEcsContainerMetadata(f.uri()+ecsContainerMetadataTaskPath, ecsMetadata)
	assert.Empty(t, ecsMetadata)
}

// ---------------------------------------------------------------------------
// Call 2: Limits handling
// ---------------------------------------------------------------------------

// A 200 from the container endpoint without a "Limits" object does not panic:
// it is retried, and in the end CPU/Memory are absent.
func TestGetEcsEnvoyContainerMetadata_200WithoutLimits(t *testing.T) {
	for name, body := range map[string]string{
		"NoLimitsKey":     `{"Name": "ecs-service-connect-abc"}`,
		"EmptyObject":     `{}`,
		"LimitsNull":      `{"Limits": null}`,
		"LimitsNotObject": `{"Limits": "2"}`,
		"JSONNull":        `null`, // unmarshals into a nil map without error
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, nil, []tmdsResponse{ok(body)})
			ecsMetadata := map[string]interface{}{}
			assert.NotPanics(t, func() { getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata) })
			assert.Empty(t, ecsMetadata)
			_, containerCalls, _ := f.counts()
			assert.Equal(t, len(tmdsContainerRetry.backoffs)+1, containerCalls)
		})
	}
}

// BuildMetadata does not panic on a container response without Limits, and keeps
// the task fields and supportedIPFamilies.
func TestBuildMetadata_ContainerEndpoint200WithoutLimits(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(`{}`)})
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())
	var md *map[string]interface{}
	assert.NotPanics(t, func() { md, _ = BuildMetadata() })
	mapping := (*md)[metadataNamespace].(map[string]interface{})
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
	info := ecsInfo(t, mapping)
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:cluster/test", info[ecsClusterArnKey])
	assert.NotContains(t, info, ecsEnvoyContainerCpuLimit)
}

// Limits present but CPU missing: CPU is omitted (not emitted as "<nil>").
func TestGetEcsEnvoyContainerMetadata_LimitsWithoutCPU_OmitsCPU(t *testing.T) {
	f := newFakeTmds(t, nil, []tmdsResponse{ok(`{"Limits": {"Memory": 512}}`)})
	ecsMetadata := map[string]interface{}{}
	getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
	assert.NotContains(t, ecsMetadata, ecsEnvoyContainerCpuLimit)
	assert.Equal(t, "512", ecsMetadata[ecsEnvoyContainerMemoryLimit])
}

// Limits present but Memory missing: Memory is omitted (not emitted as "<nil>").
// The TMDS schema marks Limits.CPU and Limits.Memory as omitempty.
func TestGetEcsEnvoyContainerMetadata_LimitsWithoutMemory_OmitsMemory(t *testing.T) {
	f := newFakeTmds(t, nil, []tmdsResponse{ok(`{"Limits": {"CPU": 256}}`)})
	ecsMetadata := map[string]interface{}{}
	getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
	assert.Equal(t, "256", ecsMetadata[ecsEnvoyContainerCpuLimit])
	assert.NotContains(t, ecsMetadata, ecsEnvoyContainerMemoryLimit)
}

func TestGetEcsEnvoyContainerMetadata_EmptyLimits_OmitsBoth(t *testing.T) {
	f := newFakeTmds(t, nil, []tmdsResponse{ok(`{"Limits": {}}`)})
	ecsMetadata := map[string]interface{}{}
	getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
	assert.Empty(t, ecsMetadata)
}

// Numeric formatting of Limits values via fmt.Sprintf("%v", float64).
func TestGetEcsEnvoyContainerMetadata_LimitsFormatting(t *testing.T) {
	for _, tc := range []struct {
		name, body, cpu, mem string
	}{
		{"Integers", `{"Limits": {"CPU": 1024, "Memory": 2048}}`, "1024", "2048"},
		{"Fractional", `{"Limits": {"CPU": 0.5, "Memory": 0.25}}`, "0.5", "0.25"},
		{"Zero", `{"Limits": {"CPU": 0, "Memory": 0}}`, "0", "0"},
		{"Large", `{"Limits": {"CPU": 1000000, "Memory": 123456789}}`, "1e+06", "1.23456789e+08"},
		{"Strings", `{"Limits": {"CPU": "2", "Memory": ""}}`, "2", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTmds(t, nil, []tmdsResponse{ok(tc.body)})
			ecsMetadata := map[string]interface{}{}
			getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
			assert.Equal(t, tc.cpu, ecsMetadata[ecsEnvoyContainerCpuLimit])
			if tc.mem == "" {
				// An empty string value is the only case the `!= ""` guard skips.
				assert.NotContains(t, ecsMetadata, ecsEnvoyContainerMemoryLimit)
			} else {
				assert.Equal(t, tc.mem, ecsMetadata[ecsEnvoyContainerMemoryLimit])
			}
		})
	}
}

func TestGetEcsEnvoyContainerMetadata_ConnectionError(t *testing.T) {
	f := newFakeTmds(t, nil, nil)
	uri := f.uri()
	f.srv.Close()
	ecsMetadata := map[string]interface{}{}
	assert.NotPanics(t, func() { getEcsEnvoyContainerMetadata(uri, ecsMetadata) })
	assert.Empty(t, ecsMetadata)
}

// ---------------------------------------------------------------------------
// Call 3: every path in getEcsContainerSupportedIPFamilies that returns ""
// ---------------------------------------------------------------------------

// supportedIPFamiliesFromUri fetches /task the way buildMetadataForEcsPlatform does
// and derives supportedIPFamilies from it.
func supportedIPFamiliesFromUri(uri string) string {
	return supportedIPFamiliesFromTaskMetadata(getEcsContainerMetadata(uri, map[string]interface{}{}))
}

func supportedIPFamiliesFor(t *testing.T, taskBody string) string {
	f := newFakeTmds(t, []tmdsResponse{ok(taskBody)}, nil)
	return supportedIPFamiliesFromUri(f.uri() + ecsContainerMetadataTaskPath)
}

// Path 1a: getEcsMetadata fails because the HTTP request fails.
func TestGetEcsContainerSupportedIPFamilies_Empty_MetadataFetchError(t *testing.T) {
	f := newFakeTmds(t, nil, nil)
	uri := f.uri() + ecsContainerMetadataTaskPath
	f.srv.Close()
	assert.Equal(t, "", supportedIPFamiliesFromUri(uri))
}

// Path 1b: getEcsMetadata fails because the body is not a JSON object.
func TestGetEcsContainerSupportedIPFamilies_Empty_MetadataParseError(t *testing.T) {
	for name, body := range map[string]string{
		"JSONString": ecsAgent500JSONStringBody,
		"PlainText":  tollbooth429PlainTextBody,
		"EmptyBody":  ``,
		"Truncated":  `{"Containers": [`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "", supportedIPFamiliesFor(t, body))
		})
	}
}

// Path 2: Containers missing or empty.
func TestGetEcsContainerSupportedIPFamilies_Empty_ContainersMissingOrEmpty(t *testing.T) {
	for name, body := range map[string]string{
		"Missing":  `{"Cluster": "TestCluster"}`,
		"Null":     `{"Containers": null}`,
		"Empty":    `{"Containers": []}`,
		"JSONNull": `null`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "", supportedIPFamiliesFor(t, body))
		})
	}
}

// Path 3: no container has a recognisable NetworkMode (no Networks anywhere, or
// only "container:<id>" modes, or no NetworkMode key).
func TestGetEcsContainerSupportedIPFamilies_Empty_NetworkModeUndetermined(t *testing.T) {
	for name, containers := range map[string]string{
		"NoNetworksOnAnyContainer": `[{"Name": "a"}, {"Name": "b", "Networks": []}]`,
		"OnlyContainerModes":       `[{"Name": "a", "Networks": [{"NetworkMode": "container:abc", "IPv4Addresses": ["10.0.0.1"]}]}]`,
		"NoNetworkModeKey":         `[{"Name": "a", "Networks": [{"IPv4Addresses": ["10.0.0.1"]}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
		})
	}
}

// Path 4: awsvpc mode, and containers[0] has no Networks / no IP addresses.
func TestGetEcsContainerSupportedIPFamilies_Empty_AwsvpcFirstContainerHasNoIPs(t *testing.T) {
	for name, containers := range map[string]string{
		"FirstHasNetworksButNoIPs": `[{"Name": "a", "Networks": [{"NetworkMode": "awsvpc"}]}]`,
		"FirstHasEmptyIPLists":     `[{"Name": "a", "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": [], "IPv6Addresses": []}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
		})
	}
}

// Path 4 (variant): awsvpc, containers[0] has no Networks, containers[1] has them.
// All containers share the task ENI in awsvpc, so the first container with
// addresses is used.
func TestGetEcsContainerSupportedIPFamilies_AwsvpcFirstContainerLacksNetworks(t *testing.T) {
	containers := `[
		{"Name": "app", "Type": "NORMAL", "KnownStatus": "PULLED"},
		{"Name": "ecs-service-connect-abc", "Type": "NORMAL", "KnownStatus": "RUNNING",
		 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.1.10"]}]}
	]`
	assert.Equal(t, "IPv4_ONLY", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
}

// Same data, either order: the result does not depend on the order of Containers.
func TestGetEcsContainerSupportedIPFamilies_AwsvpcResultIndependentOfContainerOrder(t *testing.T) {
	withNetworks := `{"Name": "ecs-service-connect-abc", "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.1.10"]}]}`
	withoutNetworks := `{"Name": "app"}`

	assert.Equal(t, "IPv4_ONLY", supportedIPFamiliesFor(t, awsvpcTaskBody(`[`+withNetworks+`,`+withoutNetworks+`]`)))
	assert.Equal(t, "IPv4_ONLY", supportedIPFamiliesFor(t, awsvpcTaskBody(`[`+withoutNetworks+`,`+withNetworks+`]`)))
}

// Path 5: bridge mode without a CNI_PAUSE container.
func TestGetEcsContainerSupportedIPFamilies_Empty_BridgeModeNoPauseContainer(t *testing.T) {
	containers := `[{"Name": "app", "Type": "NORMAL", "Networks": [{"NetworkMode": "bridge", "IPv4Addresses": ["172.17.0.2"]}]}]`
	assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
}

// Path 5 (variant): bridge mode, CNI_PAUSE container present but with no IPs.
func TestGetEcsContainerSupportedIPFamilies_Empty_BridgeModePauseContainerHasNoIPs(t *testing.T) {
	containers := `[{"Name": "pause", "Type": "CNI_PAUSE", "Networks": [{"NetworkMode": "bridge"}]}]`
	assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
}

// Path 6: a valid but unsupported network mode (host / none / default) hits the
// default branch. This is deterministic for every task in these modes.
func TestGetEcsContainerSupportedIPFamilies_Empty_UnsupportedNetworkMode_CurrentBehavior(t *testing.T) {
	for _, mode := range []string{"host", "none", "default"} {
		t.Run(mode, func(t *testing.T) {
			containers := `[{"Name": "a", "Networks": [{"NetworkMode": "` + mode + `", "IPv4Addresses": ["10.0.0.1"]}]}]`
			// TODO: decide the desired value for host mode (e.g. derive from the IPs present)
			// rather than silently omitting supportedIPFamilies.
			assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
		})
	}
}

// Positive control for awsvpc: dual stack on containers[0].
func TestGetEcsContainerSupportedIPFamilies_AwsvpcDualStack(t *testing.T) {
	containers := `[{"Name": "a", "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.0.1"], "IPv6Addresses": ["2001:db8::1"]}]}]`
	assert.Equal(t, "ALL", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
}

// Unexpected JSON shapes in /task do not panic; supportedIPFamilies is "".
func TestGetEcsContainerSupportedIPFamilies_MalformedShapes(t *testing.T) {
	for name, containers := range map[string]string{
		"ContainersNotArray":    `{"Name": "a"}`,
		"ContainerNotObject":    `["a"]`,
		"NetworksNotArray":      `[{"Name": "a", "Networks": {"NetworkMode": "awsvpc"}}]`,
		"NetworkModeNotString":  `[{"Name": "a", "Networks": [{"NetworkMode": 1}]}]`,
		"IPv4AddressesNotArray": `[{"Name": "a", "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": "10.0.0.1"}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskBody(containers))}, nil)
			var got string
			assert.NotPanics(t, func() { got = supportedIPFamiliesFromUri(f.uri() + ecsContainerMetadataTaskPath) })
			assert.Equal(t, "", got)
		})
	}
}
