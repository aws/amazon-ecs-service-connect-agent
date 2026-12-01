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
// The three TMDS calls made by buildMetadataForEcsPlatform are:
//   1. GET <uri>/task -> Cluster, TaskARN, AvailabilityZone, AvailabilityZoneID
//   2. GET <uri>      -> Limits.CPU / Limits.Memory of the envoy container
//   3. GET <uri>/task -> Containers[].Networks[] -> supportedIPFamilies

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
	ecsAgent404JSONStringBody = `"V4 container metadata handler: unable to get container metadata: container not found"`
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
	srv            *httptest.Server
}

func newFakeTmds(t *testing.T, task []tmdsResponse, container []tmdsResponse) *fakeTmds {
	return newFakeTmdsAt(t, fakeTmdsContainerPath, task, container)
}

// newFakeTmdsAt serves the container endpoint at containerPath (e.g. a /v3/... or
// /v4/... path) and the task endpoint at containerPath + "/task".
func newFakeTmdsAt(t *testing.T, containerPath string, task []tmdsResponse, container []tmdsResponse) *fakeTmds {
	f := &fakeTmds{containerPath: containerPath, task: task, container: container}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeTmds) handle(w http.ResponseWriter, r *http.Request) {
	var resp tmdsResponse
	f.mu.Lock()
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
		time.Sleep(resp.delay)
	}
	w.WriteHeader(resp.status)
	w.Write([]byte(resp.body))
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

// Call pattern: /task is fetched separately for call 1 and call 3, and the
// container endpoint once.
func TestBuildMetadataForEcsPlatform_TaskFetchedTwice_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	runEcsPlatform(t, f)

	taskCalls, containerCalls, otherCalls := f.counts()
	// TODO: fetch /task once and derive both the task fields and supportedIPFamilies from it.
	assert.Equal(t, 2, taskCalls, "/task is fetched separately for call 1 and call 3")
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
	assert.Equal(t, 3, v4Task+v4Container)
	assert.Equal(t, 0, v3Task+v3Container)
}

// Envoy still gets cluster / task ARN / AZ when calls 2 and 3 fail: call 1 ok,
// call 2 failed (no CPU/Memory), call 3 failed (no IP families).
func TestBuildMetadataForEcsPlatform_LaterCallsFail_StillHasClusterAndTaskArn(t *testing.T) {
	f := newFakeTmds(t,
		// call 1 ok, call 3 throttled
		[]tmdsResponse{ok(awsvpcTaskIPv4Body), {status: http.StatusTooManyRequests, body: tollbooth429PlainTextBody}},
		// call 2: container endpoint returns a 500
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
	assert.NotContains(t, mapping, supportedIPFamiliesKey)

	// And through the public entry point, with a fresh fake serving the same
	// sequence, BuildMetadata still returns no error.
	fresh := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body), {status: http.StatusTooManyRequests, body: tollbooth429PlainTextBody}},
		[]tmdsResponse{{status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}},
	)
	t.Setenv(ecsContainerMetadataUriV4Env, fresh.uri())
	md, err := BuildMetadata()
	assert.Nil(t, err)
	assert.Contains(t, *md, metadataNamespace)
}

// Calls 1 and 3 are separate fetches of the same /task document, so a /task
// endpoint that fails between them produces a node with a cluster/task ARN but
// no supportedIPFamilies.
func TestBuildMetadataForEcsPlatform_TaskEndpointFlapsBetweenCall1AndCall3_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body), {status: http.StatusInternalServerError, body: ecsAgent500JSONStringBody}},
		[]tmdsResponse{ok(envoyContainerBody)},
	)
	mapping := runEcsPlatform(t, f)

	info := ecsInfo(t, mapping)
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:cluster/test", info[ecsClusterArnKey])
	assert.Equal(t, "2", info[ecsEnvoyContainerCpuLimit])
	// TODO: fetch /task once and derive both the task fields and supportedIPFamilies from
	// the same document (and retry on non-200), so this cannot produce a partial node.
	assert.NotContains(t, mapping, supportedIPFamiliesKey)
}

// A slow but finite response is still used. This must keep passing after a
// client timeout is added (as long as the timeout is above 300ms). The missing
// timeout itself is not pinned here: a test for it needs an endpoint that hangs,
// which would hang today's code.
func TestBuildMetadataForEcsPlatform_SlowButFiniteResponseIsUsed(t *testing.T) {
	f := newFakeTmds(t,
		[]tmdsResponse{ok(awsvpcTaskIPv4Body)},
		[]tmdsResponse{{status: http.StatusOK, body: envoyContainerBody, delay: 300 * time.Millisecond}},
	)
	mapping := runEcsPlatform(t, f)
	assert.Equal(t, "2", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
}

// No retries: one failed response is final for each call.
func TestBuildMetadataForEcsPlatform_NoRetryOnFailure_CurrentBehavior(t *testing.T) {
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
	// TODO: retry transient failures (5xx, 404, 429) with backoff; then a later
	// successful response would be used and these counts would be > 2 / > 1.
	assert.Equal(t, 2, taskCalls)
	assert.Equal(t, 1, containerCalls)
	info := ecsInfo(t, mapping)
	assert.NotContains(t, info, ecsClusterArnKey)
	assert.NotContains(t, info, ecsEnvoyContainerCpuLimit)
	assert.NotContains(t, mapping, supportedIPFamiliesKey)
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

// Call 1 (getEcsContainerMetadata): non-200 bodies fail json.Unmarshal into a map,
// a warning is logged and no task fields are set.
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

// Call 2 (getEcsEnvoyContainerMetadata): non-200 bodies that are not JSON objects
// fail json.Unmarshal and return before the unchecked Limits assertion, so no panic.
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

// Call 3 (getEcsContainerSupportedIPFamilies): non-200 bodies -> "".
func TestGetEcsContainerSupportedIPFamilies_Non200(t *testing.T) {
	for _, tc := range non200Cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{{status: tc.status, body: tc.body}}, nil)
			assert.Equal(t, "", getEcsContainerSupportedIPFamilies(f.uri()+ecsContainerMetadataTaskPath))
		})
	}
}

// The status code is never checked: a non-200 whose body happens to be a JSON
// object is treated as valid metadata.
func TestGetEcsContainerMetadata_Non200WithJSONObjectBodyIsAccepted_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{{status: http.StatusInternalServerError, body: `{"Cluster": "FromAnErrorBody"}`}}, nil)
	ecsMetadata := map[string]interface{}{}
	getEcsContainerMetadata(f.uri()+ecsContainerMetadataTaskPath, ecsMetadata)
	// TODO: treat any non-200 as a failure (and retry if transient) instead of parsing the body.
	assert.Equal(t, "FromAnErrorBody", ecsMetadata[ecsClusterArnKey])
}

// ---------------------------------------------------------------------------
// Call 2: Limits handling
// ---------------------------------------------------------------------------

// A 200 from the container endpoint without "Limits" panics on the unchecked
// type assertion metadataMap["Limits"].(map[string]interface{}).
func TestGetEcsEnvoyContainerMetadata_200WithoutLimitsPanics_CurrentBehavior(t *testing.T) {
	for name, body := range map[string]string{
		"NoLimitsKey":     `{"Name": "ecs-service-connect-abc"}`,
		"EmptyObject":     `{}`,
		"LimitsNull":      `{"Limits": null}`,
		"LimitsNotObject": `{"Limits": "2"}`,
		"JSONNull":        `null`, // unmarshals into a nil map without error
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, nil, []tmdsResponse{ok(body)})
			// TODO: the fix should flip this to assert.NotPanics and assert that CPU/Memory are
			// simply absent (with a warning logged).
			assert.Panics(t, func() { getEcsEnvoyContainerMetadata(f.uri(), map[string]interface{}{}) })
		})
	}
}

// The panic propagates out of BuildMetadata. Nothing in buildMetadataForNode
// (envoy_bootstrap.go) recovers, so in the agent this would crash bootstrap.
func TestBuildMetadata_ContainerEndpoint200WithoutLimitsPanics_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(`{}`)})
	isolateEnv(t)
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())
	// TODO: the fix should flip this to assert.NotPanics; the node should keep cluster/task ARN
	// and supportedIPFamilies and only omit CPU/Memory.
	assert.Panics(t, func() { BuildMetadata() })
}

// Limits present but CPU missing: fmt.Sprintf("%v", nil) is "<nil>", which is != "",
// so the literal string "<nil>" is emitted as the CPU limit.
func TestGetEcsEnvoyContainerMetadata_LimitsWithoutCPU_EmitsNilString_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t, nil, []tmdsResponse{ok(`{"Limits": {"Memory": 512}}`)})
	ecsMetadata := map[string]interface{}{}
	getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
	// TODO: omit CPU when it is absent rather than emitting "<nil>".
	assert.Equal(t, "<nil>", ecsMetadata[ecsEnvoyContainerCpuLimit])
	assert.Equal(t, "512", ecsMetadata[ecsEnvoyContainerMemoryLimit])
}

// Limits present but Memory missing: the Memory limit is emitted as "<nil>".
// The TMDS schema marks Limits.CPU and Limits.Memory as omitempty.
func TestGetEcsEnvoyContainerMetadata_LimitsWithoutMemory_EmitsNilString_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t, nil, []tmdsResponse{ok(`{"Limits": {"CPU": 256}}`)})
	ecsMetadata := map[string]interface{}{}
	getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
	assert.Equal(t, "256", ecsMetadata[ecsEnvoyContainerCpuLimit])
	// TODO: omit Memory when it is absent rather than emitting "<nil>".
	assert.Equal(t, "<nil>", ecsMetadata[ecsEnvoyContainerMemoryLimit])
}

func TestGetEcsEnvoyContainerMetadata_EmptyLimits_EmitsNilStrings_CurrentBehavior(t *testing.T) {
	f := newFakeTmds(t, nil, []tmdsResponse{ok(`{"Limits": {}}`)})
	ecsMetadata := map[string]interface{}{}
	getEcsEnvoyContainerMetadata(f.uri(), ecsMetadata)
	// TODO: omit CPU and Memory when they are absent rather than emitting "<nil>".
	assert.Equal(t, "<nil>", ecsMetadata[ecsEnvoyContainerCpuLimit])
	assert.Equal(t, "<nil>", ecsMetadata[ecsEnvoyContainerMemoryLimit])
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

func supportedIPFamiliesFor(t *testing.T, taskBody string) string {
	f := newFakeTmds(t, []tmdsResponse{ok(taskBody)}, nil)
	return getEcsContainerSupportedIPFamilies(f.uri() + ecsContainerMetadataTaskPath)
}

// Path 1a: getEcsMetadata fails because the HTTP request fails.
func TestGetEcsContainerSupportedIPFamilies_Empty_MetadataFetchError(t *testing.T) {
	f := newFakeTmds(t, nil, nil)
	uri := f.uri() + ecsContainerMetadataTaskPath
	f.srv.Close()
	assert.Equal(t, "", getEcsContainerSupportedIPFamilies(uri))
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
// Network mode is found by scanning all containers, but IP families are read
// from containers[0] only, so the result is "".
func TestGetEcsContainerSupportedIPFamilies_AwsvpcFirstContainerLacksNetworks_CurrentBehavior(t *testing.T) {
	containers := `[
		{"Name": "app", "Type": "NORMAL", "KnownStatus": "PULLED"},
		{"Name": "ecs-service-connect-abc", "Type": "NORMAL", "KnownStatus": "RUNNING",
		 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.1.10"]}]}
	]`
	// TODO: in awsvpc mode all containers share the task ENI, so pick the first container that
	// has Networks (or union across containers) instead of containers[0]. Expected: "IPv4_ONLY".
	assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(containers)))
}

// Same data, opposite order: the result depends only on the order of the
// Containers array, i.e. it is deterministic given that order.
func TestGetEcsContainerSupportedIPFamilies_AwsvpcResultDependsOnContainerOrder_CurrentBehavior(t *testing.T) {
	withNetworks := `{"Name": "ecs-service-connect-abc", "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.1.10"]}]}`
	withoutNetworks := `{"Name": "app"}`

	assert.Equal(t, "IPv4_ONLY", supportedIPFamiliesFor(t, awsvpcTaskBody(`[`+withNetworks+`,`+withoutNetworks+`]`)))
	// TODO: should also be "IPv4_ONLY" once the fix stops depending on containers[0].
	assert.Equal(t, "", supportedIPFamiliesFor(t, awsvpcTaskBody(`[`+withoutNetworks+`,`+withNetworks+`]`)))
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

// Unexpected JSON shapes in /task currently panic on unchecked type assertions.
func TestGetEcsContainerSupportedIPFamilies_MalformedShapesPanic_CurrentBehavior(t *testing.T) {
	for name, containers := range map[string]string{
		"ContainersNotArray":    `{"Name": "a"}`,
		"ContainerNotObject":    `["a"]`,
		"NetworksNotArray":      `[{"Name": "a", "Networks": {"NetworkMode": "awsvpc"}}]`,
		"NetworkModeNotString":  `[{"Name": "a", "Networks": [{"NetworkMode": 1}]}]`,
		"IPv4AddressesNotArray": `[{"Name": "a", "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": "10.0.0.1"}]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskBody(containers))}, nil)
			// TODO: the fix should use checked type assertions and return "" (with a warning).
			assert.Panics(t, func() { getEcsContainerSupportedIPFamilies(f.uri() + ecsContainerMetadataTaskPath) })
		})
	}
}
