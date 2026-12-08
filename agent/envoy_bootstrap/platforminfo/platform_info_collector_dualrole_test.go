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

// Dual-role characterization tests.
//
// This agent is shipped as both the AWS App Mesh Envoy image and the ECS Service
// Connect (SC) agent. platforminfo.BuildMetadata is role-blind: it is gated only on
// AWS_EXECUTION_ENV (ECS) and on the K8s env vars (EKS), and it never looks at
// APPMESH_XDS_ENDPOINT / APPMESH_RESOURCE_ARN. These tests pin what App Mesh-shaped
// environments get today, so that a change to TMDS handling (for example, for an
// empty supportedIPFamilies or a missing CPU limit) makes its App Mesh impact visible.
//
// EC2 payload shapes follow the ECS agent TMDS handlers
// (agent/handlers/v2/response.go, agent/handlers/v4/response.go). Fargate payloads
// are illustrative, based on the public TMDS v3/v4 docs.
//
// Unlike the other file, a _CurrentBehavior suffix here does not mean a bug. It
// marks behavior that App Mesh depends on today and that a TMDS-handling change
// could alter, so such a change shows up as a deliberate test edit.
//
// Reuses helpers and fixtures from platform_info_collector_characterization_test.go:
// isolateEnv, ok, tmdsResponse, newFakeTmds, newFakeTmdsAt, ecsInfo,
// awsvpcTaskIPv4Body, envoyContainerBody.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	// TMDS v3 path layout (ECS_CONTAINER_METADATA_URI), e.g. Fargate PV 1.3.0 which
	// has no ECS_CONTAINER_METADATA_URI_V4.
	drV3ContainerPath = "/v3/0123456789abcdef-1234567890"

	// Illustrative TMDS v3 /task (e.g. Fargate PV 1.3): awsvpc, IPv4 only, without
	// AvailabilityZone or AvailabilityZoneID.
	fargateV3TaskBody = `{
		"Cluster": "arn:aws:ecs:us-west-2:111122223333:cluster/appmesh",
		"TaskARN": "arn:aws:ecs:us-west-2:111122223333:task/appmesh/f00",
		"Family": "colorteller", "Revision": "3",
		"DesiredStatus": "RUNNING", "KnownStatus": "RUNNING",
		"Limits": {"CPU": 0.25, "Memory": 512},
		"Containers": [
			{"Name": "envoy", "Type": "NORMAL", "Limits": {"CPU": 0, "Memory": 0},
			 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.2.33"]}]},
			{"Name": "app", "Type": "NORMAL", "Limits": {"CPU": 0, "Memory": 0},
			 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.2.33"]}]}
		]}`
	// Fargate v3 container endpoint: container-level Limits (CPU 0 when the task def
	// does not set container cpu).
	fargateV3ContainerBody = `{"Name": "envoy", "Limits": {"CPU": 0, "Memory": 0}}`

	// Fargate PV 1.4 TMDS v4 /task: awsvpc dual stack, AZ present. Fargate does not
	// set ECS_CONTAINER_INSTANCE_ARN. AvailabilityZoneID is intentionally absent
	// (do not assume Fargate's TMDS returns it).
	fargateV4TaskDualStackBody = `{
		"Cluster": "arn:aws:ecs:us-west-2:111122223333:cluster/appmesh",
		"TaskARN": "arn:aws:ecs:us-west-2:111122223333:task/appmesh/f04",
		"AvailabilityZone": "us-west-2a", "LaunchType": "FARGATE",
		"Limits": {"CPU": 0.5, "Memory": 1024},
		"Containers": [
			{"Name": "app", "Type": "NORMAL", "Limits": {"CPU": 0, "Memory": 0},
			 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.2.40"],
			               "IPv6Addresses": ["2600:1f14::40"], "AttachmentIndex": 0,
			               "IPv4SubnetCIDRBlock": "10.0.2.0/24", "IPv6SubnetCIDRBlock": "2600:1f14::/64"}]},
			{"Name": "envoy", "Type": "NORMAL", "Limits": {"CPU": 0, "Memory": 0},
			 "Networks": [{"NetworkMode": "awsvpc", "IPv4Addresses": ["10.0.2.40"],
			               "IPv6Addresses": ["2600:1f14::40"], "AttachmentIndex": 0}]}
		]}`
	fargateV4ContainerBody = `{"Name": "envoy", "Limits": {"CPU": 0, "Memory": 0}}`

	// ECS EC2 host network mode as the ECS agent renders it: docker reports a
	// "host" network with IPAddress "" so IPv4Addresses is [""] (a non-empty array
	// holding an empty string).
	ec2HostModeTaskBody = `{
		"Cluster": "appmesh-ec2", "TaskARN": "arn:aws:ecs:us-west-2:111122223333:task/appmesh-ec2/h01",
		"AvailabilityZone": "us-west-2b", "AvailabilityZoneID": "usw2-az2",
		"Containers": [
			{"Name": "envoy", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "host", "IPv4Addresses": [""]}]},
			{"Name": "app", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "host", "IPv4Addresses": [""]}]}
		]}`

	// ECS EC2 bridge network mode WITHOUT Service Connect: there is no CNI_PAUSE
	// container (pause containers in bridge mode exist only for SC tasks).
	ec2BridgeNoScTaskBody = `{
		"Cluster": "appmesh-ec2", "TaskARN": "arn:aws:ecs:us-west-2:111122223333:task/appmesh-ec2/b01",
		"AvailabilityZone": "us-west-2b", "AvailabilityZoneID": "usw2-az2",
		"Containers": [
			{"Name": "envoy", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "bridge", "IPv4Addresses": ["172.17.0.3"]}]},
			{"Name": "app", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "bridge", "IPv4Addresses": ["172.17.0.2"]}]}
		]}`

	// ECS EC2 bridge WITH Service Connect: CNI_PAUSE container is dual-stack.
	ec2BridgeScDualStackPauseTaskBody = `{
		"Cluster": "sc-ec2", "TaskARN": "arn:aws:ecs:us-west-2:111122223333:task/sc-ec2/b02",
		"AvailabilityZone": "us-west-2b", "AvailabilityZoneID": "usw2-az2",
		"Containers": [
			{"Name": "~internal~ecs~pause-ecs-service-connect", "Type": "CNI_PAUSE",
			 "Networks": [{"NetworkMode": "bridge", "IPv4Addresses": ["169.254.0.2"], "IPv6Addresses": ["fd00::2"]}]},
			{"Name": "app", "Type": "NORMAL",
			 "Networks": [{"NetworkMode": "bridge", "IPv4Addresses": ["172.17.0.2"]}]}
		]}`

	ec2ContainerBody = `{"Name": "envoy", "Limits": {"CPU": 256, "Memory": 512}}`
)

// newV3Tmds serves a TMDS v3 path layout with one fixed response per endpoint.
func newV3Tmds(t *testing.T, taskBody, containerBody string) *fakeTmds {
	return newFakeTmdsAt(t, drV3ContainerPath, []tmdsResponse{ok(taskBody)}, []tmdsResponse{ok(containerBody)})
}

// appMeshEnv sets the env an App Mesh envoy container carries on ECS: a virtual
// node ARN, and no APPMESH_XDS_ENDPOINT override (the agent then uses the regional
// endpoint). It clears the SC-only APPNET_CONTAINER_IP_MAPPING. platforminfo reads
// none of these except APPNET_CONTAINER_IP_MAPPING (bridge mode only).
func appMeshEnv(t *testing.T) {
	t.Setenv("APPMESH_RESOURCE_ARN", "arn:aws:appmesh:us-west-2:111122223333:mesh/m/virtualNode/vn")
	t.Setenv("APPMESH_XDS_ENDPOINT", "")
	t.Setenv("APPNET_CONTAINER_IP_MAPPING", "")
}

// scEnv sets the env the ECS agent injects into the SC container on EC2
// (ecs-agent agent/engine/serviceconnect/manager_linux.go initAgentEnvironment +
// PopulateServiceConnectContainerMappingEnvVar*).
func scEnv(t *testing.T, containerIPMapping string) {
	t.Setenv("APPMESH_RESOURCE_ARN", "arn:aws:ecs:us-west-2:111122223333:task-set/c/s/ecs-svc")
	t.Setenv("APPMESH_XDS_ENDPOINT", "unix:///var/run/ecs/relay/envoy_xds.sock")
	t.Setenv("APPNET_AGENT_ADMIN_MODE", "uds")
	t.Setenv("APPNET_CONTAINER_IP_MAPPING", containerIPMapping)
	t.Setenv(ecsContainerInstanceArnEnvVar, "arn:aws:ecs:us-west-2:111122223333:container-instance/c/i1")
}

func runEcsPlatformWith(t *testing.T, launchType, v4uri, v3uri string) map[string]interface{} {
	t.Setenv(ecsExecutionEnvVar, launchType)
	if v4uri != "" {
		t.Setenv(ecsContainerMetadataUriV4Env, v4uri)
	}
	if v3uri != "" {
		t.Setenv(ecsContainerMetadataUriEnv, v3uri)
	}
	mapping := make(map[string]interface{})
	buildMetadataForEcsPlatform(mapping)
	return mapping
}

func zoneIdOf(t *testing.T, mapping map[string]interface{}) string {
	s, err := structpb.NewStruct(map[string]interface{}{metadataNamespace: mapping})
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	return GetZoneId(s)
}

// ---------------------------------------------------------------------------
// App Mesh on Fargate PV 1.3: only ECS_CONTAINER_METADATA_URI (v3) is present.
// ---------------------------------------------------------------------------

func TestDualRole_AppMeshFargatePV13_V3OnlyUri_CurrentBehavior(t *testing.T) {
	isolateEnv(t)
	appMeshEnv(t)
	f := newV3Tmds(t, fargateV3TaskBody, fargateV3ContainerBody)
	mapping := runEcsPlatformWith(t, "AWS_ECS_FARGATE", "", f.uri())

	// Same call pattern as v4, against the v3 base URI.
	taskCalls, containerCalls, otherCalls := f.counts()
	assert.Equal(t, 1, taskCalls)
	assert.Equal(t, 1, containerCalls)
	assert.Equal(t, 0, otherCalls)

	// v3 awsvpc yields IPv4_ONLY from containers[0].
	assert.Equal(t, "IPv4_ONLY", mapping[supportedIPFamiliesKey])
	// No AZ / AZ ID in v3 -> no node.locality from GetZoneId.
	assert.NotContains(t, mapping, AvailabilityZoneKey)
	assert.NotContains(t, mapping, AvailabilityZoneIDKey)
	assert.Equal(t, "", zoneIdOf(t, mapping))

	// Container-level CPU 0 is reported verbatim as "0" (NOT task-level 0.25 vCPU).
	assert.Equal(t, map[string]interface{}{
		ecsLaunchTypeKey:             "AWS_ECS_FARGATE",
		ecsClusterArnKey:             "arn:aws:ecs:us-west-2:111122223333:cluster/appmesh",
		ecsTaskArnKey:                "arn:aws:ecs:us-west-2:111122223333:task/appmesh/f00",
		ecsEnvoyContainerCpuLimit:    "0",
		ecsEnvoyContainerMemoryLimit: "0",
	}, ecsInfo(t, mapping), "no ecsContainerInstanceArn on Fargate")
}

// Task-level Limits (vCPU float) and container-level Limits (CPU units) are
// different quantities. The reported CPU must be the envoy container's (256),
// never the task-level 0.25 vCPU. The /task envoy entry and the container
// endpoint agree here, so this holds whether the value is read from the
// container endpoint (today) or from the envoy entry in /task.
func TestDualRole_CpuLimitIsEnvoyContainerLimitNotTaskLimit(t *testing.T) {
	isolateEnv(t)
	taskBody := strings.Replace(fargateV3TaskBody,
		`{"Name": "envoy", "Type": "NORMAL", "Limits": {"CPU": 0, "Memory": 0},`,
		`{"Name": "envoy", "Type": "NORMAL", "Limits": {"CPU": 256, "Memory": 512},`, 1)
	if !assert.NotEqual(t, fargateV3TaskBody, taskBody, "fixture replacement did not apply") {
		t.FailNow()
	}
	f := newV3Tmds(t, taskBody, `{"Name": "envoy", "Limits": {"CPU": 256, "Memory": 512}}`)
	mapping := runEcsPlatformWith(t, "AWS_ECS_FARGATE", "", f.uri())
	info := ecsInfo(t, mapping)
	assert.Equal(t, "256", info[ecsEnvoyContainerCpuLimit])
}

// ---------------------------------------------------------------------------
// App Mesh / SC on Fargate PV 1.4: v4 shape
// ---------------------------------------------------------------------------

func TestDualRole_FargateV4DualStack_CurrentBehavior(t *testing.T) {
	isolateEnv(t)
	appMeshEnv(t)
	f := newFakeTmds(t, []tmdsResponse{ok(fargateV4TaskDualStackBody)}, []tmdsResponse{ok(fargateV4ContainerBody)})
	v3 := newV3Tmds(t, fargateV3TaskBody, fargateV3ContainerBody)
	mapping := runEcsPlatformWith(t, "AWS_ECS_FARGATE", f.uri(), v3.uri())

	v3Task, v3Container, _ := v3.counts()
	assert.Equal(t, 0, v3Task+v3Container, "v4 wins when both are present")
	assert.Equal(t, "ALL", mapping[supportedIPFamiliesKey])
	assert.Equal(t, "us-west-2a", mapping[AvailabilityZoneKey])
	assert.NotContains(t, mapping, AvailabilityZoneIDKey, "absent AZ ID is simply omitted")
	assert.Equal(t, "", zoneIdOf(t, mapping))
	assert.Equal(t, "0", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
}

// ---------------------------------------------------------------------------
// App Mesh on ECS EC2, host and bridge (non-SC) network modes: supportedIPFamilies
// is DETERMINISTICALLY absent today, independent of TMDS health.
// ---------------------------------------------------------------------------

func TestDualRole_AppMeshEc2HostMode_IPFamiliesAlwaysAbsent_CurrentBehavior(t *testing.T) {
	isolateEnv(t)
	appMeshEnv(t)
	f := newFakeTmds(t, []tmdsResponse{ok(ec2HostModeTaskBody)}, []tmdsResponse{ok(ec2ContainerBody)})
	mapping := runEcsPlatformWith(t, "AWS_ECS_EC2", f.uri(), "")

	// Both calls succeeded, and /task was NOT retried: an empty supportedIPFamilies
	// is a valid result in host mode, not a failed request ...
	taskCalls, containerCalls, _ := f.counts()
	assert.Equal(t, 1, taskCalls)
	assert.Equal(t, 1, containerCalls)
	info := ecsInfo(t, mapping)
	assert.Equal(t, "256", info[ecsEnvoyContainerCpuLimit])
	assert.Equal(t, "usw2-az2", zoneIdOf(t, mapping))
	// ... and supportedIPFamilies is absent because "host" hits the default branch.
	// Retrying until supportedIPFamilies is non-empty would always exhaust the
	// retry budget here; failing bootstrap on empty families would break every
	// App Mesh host-mode task.
	assert.NotContains(t, mapping, supportedIPFamiliesKey)
}

// The ECS agent renders host-mode IPv4Addresses as [""]. getIPFamiliesFromContainer
// counts that as "has IPv4". Any fix that routes host mode (or "scan all
// containers" fallbacks) through getIPFamiliesFromContainer would emit IPv4_ONLY
// from an empty-string address.
func TestDualRole_HostModeEmptyStringAddressCountsAsIPv4_CurrentBehavior(t *testing.T) {
	container := map[string]interface{}{
		"Networks": []interface{}{
			map[string]interface{}{"NetworkMode": "host", "IPv4Addresses": []interface{}{""}},
		},
	}
	assert.Equal(t, "IPv4_ONLY", getIPFamiliesFromContainer(container))
}

func TestDualRole_AppMeshEc2BridgeNoPause_IPFamiliesAlwaysAbsent_CurrentBehavior(t *testing.T) {
	isolateEnv(t)
	appMeshEnv(t)
	f := newFakeTmds(t, []tmdsResponse{ok(ec2BridgeNoScTaskBody)}, []tmdsResponse{ok(ec2ContainerBody)})
	mapping := runEcsPlatformWith(t, "AWS_ECS_EC2", f.uri(), "")

	assert.NotContains(t, mapping, supportedIPFamiliesKey, "bridge without CNI_PAUSE -> always empty")
	assert.Equal(t, "usw2-az2", zoneIdOf(t, mapping))
	assert.Equal(t, "256", ecsInfo(t, mapping)[ecsEnvoyContainerCpuLimit])
}

// ECS Anywhere (EXTERNAL launch type): bridge/host only; same deterministic
// absence as EC2. The launch type string is passed through verbatim.
func TestDualRole_EcsAnywhereBridge_CurrentBehavior(t *testing.T) {
	isolateEnv(t)
	appMeshEnv(t)
	f := newFakeTmds(t, []tmdsResponse{ok(ec2BridgeNoScTaskBody)}, []tmdsResponse{ok(ec2ContainerBody)})
	mapping := runEcsPlatformWith(t, "AWS_ECS_EXTERNAL", f.uri(), "")
	assert.Equal(t, "AWS_ECS_EXTERNAL", ecsInfo(t, mapping)[ecsLaunchTypeKey])
	assert.NotContains(t, mapping, supportedIPFamiliesKey)
}

// ---------------------------------------------------------------------------
// Role blindness: identical TMDS -> identical platform info for App Mesh and SC,
// EXCEPT in bridge mode where APPNET_CONTAINER_IP_MAPPING (SC-only env) is read.
// ---------------------------------------------------------------------------

func TestDualRole_AwsvpcOutputIdenticalForAppMeshAndSC(t *testing.T) {
	run := func(t *testing.T, setRole func(*testing.T)) map[string]interface{} {
		isolateEnv(t)
		setRole(t)
		f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
		return runEcsPlatformWith(t, "AWS_ECS_EC2", f.uri(), "")
	}
	var appMesh, sc map[string]interface{}
	t.Run("appmesh", func(t *testing.T) { appMesh = run(t, appMeshEnv) })
	t.Run("sc", func(t *testing.T) {
		sc = run(t, func(t *testing.T) { scEnv(t, `{"app":"10.0.1.10"}`) })
	})
	// Only difference: ecsContainerInstanceArn, which the ECS agent injects into the
	// SC container only (App Mesh envoy containers do not get it).
	scInfo, isMap := sc[ecsPlatformInfoKey].(map[string]interface{})
	if !assert.True(t, isMap, "sc subtest produced no ecsPlatformInfo: %v", sc) || !assert.NotNil(t, appMesh) {
		t.FailNow()
	}
	assert.Equal(t, "arn:aws:ecs:us-west-2:111122223333:container-instance/c/i1", scInfo[ecsContainerInstanceArnKey])
	delete(scInfo, ecsContainerInstanceArnKey)
	assert.Equal(t, appMesh, sc)
}

func TestDualRole_BridgeDualStackPause_DependsOnScOnlyEnv_CurrentBehavior(t *testing.T) {
	cases := []struct {
		name    string
		setRole func(*testing.T)
		want    string
	}{
		// App Mesh never has a CNI_PAUSE container in bridge, but if it did, the
		// missing SC env var defaults to ALL.
		{"NoMapping_AppMeshShaped", appMeshEnv, "ALL"},
		{"ScIPv4Mapping", func(t *testing.T) { scEnv(t, `{"app":"172.17.0.2"}`) }, "ALL"},
		{"ScIPv6Mapping", func(t *testing.T) { scEnv(t, `{"app":"fd00::5"}`) }, "IPv6_ONLY"},
		{"ScMalformedMapping", func(t *testing.T) { scEnv(t, `not json`) }, "ALL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateEnv(t)
			tc.setRole(t)
			f := newFakeTmds(t, []tmdsResponse{ok(ec2BridgeScDualStackPauseTaskBody)}, []tmdsResponse{ok(ec2ContainerBody)})
			mapping := runEcsPlatformWith(t, "AWS_ECS_EC2", f.uri(), "")
			assert.Equal(t, tc.want, mapping[supportedIPFamiliesKey])
		})
	}
}

// ---------------------------------------------------------------------------
// No AWS_EXECUTION_ENV (App Mesh on EKS, or any non-ECS host): the ECS path is a
// no-op even if a TMDS URI is present; EKS AZ comes from IMDS, only when all three
// K8s env vars are set.
// ---------------------------------------------------------------------------

func TestDualRole_NoExecutionEnv_TmdsIgnored_EksUsesImds(t *testing.T) {
	isolateEnv(t)
	appMeshEnv(t)
	tmds := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	t.Setenv(ecsContainerMetadataUriV4Env, tmds.uri())

	var imdsMu sync.Mutex
	imdsCalls := 0
	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imdsMu.Lock()
		imdsCalls++
		imdsMu.Unlock()
		switch r.URL.Path {
		case ec2MetadataTokenResource:
			w.Write([]byte("tok"))
		case "/latest/meta-data/" + azQuery:
			w.Write([]byte("us-west-2c"))
		case "/latest/meta-data/" + azIDQuery:
			w.Write([]byte("usw2-az3"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(imds.Close)
	t.Setenv(ec2MetadataUriEnvForTesting, imds.URL)
	t.Setenv(k8sVersionEnvVar, "v1.29")
	t.Setenv(podUidEnvVar, "uid")
	t.Setenv(appMeshControllerVersionEnvVar, "v1.12.0")

	md, err := BuildMetadata()
	assert.NoError(t, err)
	mapping := (*md)[metadataNamespace].(map[string]interface{})

	taskCalls, containerCalls, _ := tmds.counts()
	assert.Equal(t, 0, taskCalls+containerCalls, "TMDS is never called without AWS_EXECUTION_ENV")
	assert.NotContains(t, mapping, ecsPlatformInfoKey)
	assert.NotContains(t, mapping, supportedIPFamiliesKey, "EKS never gets supportedIPFamilies")
	assert.Equal(t, "us-west-2c", mapping[AvailabilityZoneKey])
	assert.Equal(t, "usw2-az3", mapping[AvailabilityZoneIDKey])
	imdsMu.Lock()
	assert.Equal(t, 4, imdsCalls, "2 x (token PUT + GET)")
	imdsMu.Unlock()
}

// ECS: IMDS must never be contacted from the ECS path (SC awsvpc tasks commonly
// cannot reach IMDS). Pins that only TMDS is used when AWS_EXECUTION_ENV is set
// and the K8s env vars are absent.
func TestDualRole_EcsPathNeverCallsImds(t *testing.T) {
	isolateEnv(t)
	scEnv(t, `{"app":"10.0.1.10"}`)
	var imdsMu sync.Mutex
	imdsCalls := 0
	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imdsMu.Lock()
		imdsCalls++
		imdsMu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(imds.Close)
	t.Setenv(ec2MetadataUriEnvForTesting, imds.URL)
	f := newFakeTmds(t, []tmdsResponse{ok(awsvpcTaskIPv4Body)}, []tmdsResponse{ok(envoyContainerBody)})
	t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
	t.Setenv(ecsContainerMetadataUriV4Env, f.uri())

	_, err := BuildMetadata()
	assert.NoError(t, err)
	imdsMu.Lock()
	assert.Equal(t, 0, imdsCalls)
	imdsMu.Unlock()
}

// AWS_EXECUTION_ENV is the only gate: a non-ECS value (e.g. a user-set value,
// or Lambda-like strings) still enters the ECS path and is reported as the launch
// type. Any new behavior gated on "is ECS" inherits this.
func TestDualRole_AnyExecutionEnvValueEntersEcsPath_CurrentBehavior(t *testing.T) {
	isolateEnv(t)
	mapping := runEcsPlatformWith(t, "AWS_Lambda_go1.x", "", "")
	assert.Equal(t, map[string]interface{}{
		ecsPlatformInfoKey: map[string]interface{}{ecsLaunchTypeKey: "AWS_Lambda_go1.x"},
	}, mapping)
}

// ---------------------------------------------------------------------------
// Failure is non-fatal for BOTH roles today: an unreachable TMDS yields a node
// with only the launch type, and BuildMetadata returns no error.
// ---------------------------------------------------------------------------

func TestDualRole_UnreachableTmdsIsNonFatal_CurrentBehavior(t *testing.T) {
	// A closed httptest server: connections are refused.
	dead := newFakeTmds(t, nil, nil)
	deadURI := dead.uri()
	dead.srv.Close()

	for name, setRole := range map[string]func(*testing.T){
		"appmesh": appMeshEnv,
		"sc":      func(t *testing.T) { scEnv(t, `{"app":"10.0.1.10"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			isolateEnv(t)
			setRole(t)
			t.Setenv(ecsExecutionEnvVar, "AWS_ECS_EC2")
			t.Setenv(ecsContainerMetadataUriV4Env, deadURI)
			md, err := BuildMetadata()
			assert.NoError(t, err)
			mapping := (*md)[metadataNamespace].(map[string]interface{})
			info := mapping[ecsPlatformInfoKey].(map[string]interface{})
			assert.NotContains(t, info, ecsClusterArnKey)
			assert.NotContains(t, info, ecsEnvoyContainerCpuLimit)
			assert.NotContains(t, mapping, supportedIPFamiliesKey)
			assert.NotContains(t, mapping, AvailabilityZoneIDKey)
		})
	}
}
