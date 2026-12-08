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

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-app-mesh-agent/agent/client"
	"github.com/aws/aws-app-mesh-agent/agent/envoy_bootstrap/env"
	"google.golang.org/protobuf/types/known/structpb"

	log "github.com/sirupsen/logrus"
)

const (
	metadataNamespace = "aws.appmesh.platformInfo"

	// K8s Info
	k8sVersionEnvVar               = "APPMESH_PLATFORM_K8S_VERSION"
	podUidEnvVar                   = "APPMESH_PLATFORM_K8S_POD_UID"
	appMeshControllerVersionEnvVar = "APPMESH_PLATFORM_APP_MESH_CONTROLLER_VERSION"
	k8sPlatformInfoKey             = "k8sPlatformInfo"
	k8sVersionKey                  = "k8sVersion"
	podUidKey                      = "podUid"
	appMeshControllerVersionKey    = "appMeshControllerVersion"

	// ECS Info
	ecsExecutionEnvVar            = "AWS_EXECUTION_ENV"
	ecsContainerMetadataUriEnv    = "ECS_CONTAINER_METADATA_URI"
	ecsContainerMetadataUriV4Env  = "ECS_CONTAINER_METADATA_URI_V4"
	ecsContainerMetadataTaskPath  = "/task"
	ecsPlatformInfoKey            = "ecsPlatformInfo"
	ecsLaunchTypeKey              = "ecsLaunchType"
	ecsClusterArnKey              = "ecsClusterArn"
	ecsTaskArnKey                 = "ecsTaskArn"
	ecsEnvoyContainerCpuLimit     = "CPU"
	ecsEnvoyContainerMemoryLimit  = "Memory"
	ecsContainerInstanceArnEnvVar = "ECS_CONTAINER_INSTANCE_ARN"
	ecsContainerInstanceArnKey    = "ecsContainerInstanceArn"

	// Platform independent information
	ec2MetadataUriEnvForTesting = "EC2_METADATA_HOST_ONLY_FOR_TESTING"
	ec2MetadataHost             = "http://169.254.169.254"
	azQuery                     = "placement/availability-zone"
	azIDQuery                   = "placement/availability-zone-id"
	AvailabilityZoneKey         = "AvailabilityZone"
	AvailabilityZoneIDKey       = "AvailabilityZoneID"
	supportedIPFamiliesKey      = "supportedIPFamilies"
	fipsModeEnabledKey          = "fipsModeEnabled"
	ec2MetadataTokenResource    = "/latest/api/token"
	ec2ImdsTokenHeader          = "X-aws-ec2-metadata-token"
	ec2ImdsTokenTtlHeader       = "X-aws-ec2-metadata-token-ttl-seconds"

	// System Information
	systemInfoKey       = "systemInfo"
	sysPlatformKey      = "systemPlatform"
	sysKernelVersionKey = "systemKernelVersion"
)

// tmdsRetryPolicy sets how one TMDS endpoint is retried: up to len(backoffs)+1
// attempts, each limited to tmdsAttemptTimeout, waiting backoffs[i] before
// attempt i+2. budget caps the total time of all attempts and backoffs.
type tmdsRetryPolicy struct {
	backoffs []time.Duration
	budget   time.Duration
}

// newTmdsRetryPolicy returns a policy whose budget fits every attempt at its
// full attemptTimeout plus all backoffs, so the budget never shortens an attempt.
// The budget is computed once, from the attemptTimeout passed in.
func newTmdsRetryPolicy(attemptTimeout time.Duration, backoffs ...time.Duration) tmdsRetryPolicy {
	budget := time.Duration(len(backoffs)+1) * attemptTimeout
	for _, backoff := range backoffs {
		budget += backoff
	}
	return tmdsRetryPolicy{backoffs: backoffs, budget: budget}
}

// defaultTmdsAttemptTimeout leaves room for a slow but healthy TMDS (for example
// on a loaded host), because a response that times out is lost.
const defaultTmdsAttemptTimeout = 2 * time.Second

// TMDS request settings. Variables so tests can shorten them. If TMDS accepts
// connections but never answers, bootstrap waits at most about 10.6s in total:
// 6.5s for /task plus 4.1s for the container endpoint, fetched one after the other.
var (
	// The production budgets below are computed from defaultTmdsAttemptTimeout,
	// not from this variable. Raising this alone can let a budget cut the last
	// attempt short, so tests change it only through setTmdsRetryForTest, which
	// sets the timeout and the budgets together.
	tmdsAttemptTimeout = defaultTmdsAttemptTimeout
	// /task gives the task fields and supportedIPFamilies: 3 attempts, 6.5s.
	tmdsTaskRetry = newTmdsRetryPolicy(defaultTmdsAttemptTimeout, 100*time.Millisecond, 400*time.Millisecond)
	// The container endpoint gives only the envoy CPU and memory limits: 2 attempts, 4.1s.
	tmdsContainerRetry = newTmdsRetryPolicy(defaultTmdsAttemptTimeout, 100*time.Millisecond)
	tmdsHttpClient     = &http.Client{}
)

const (
	// maxTmdsBodyBytes bounds how much of a TMDS response is read. A larger
	// response is rejected and not retried.
	maxTmdsBodyBytes = 1 << 20
	// maxLoggedBodyBytes bounds how much of a failed response body is logged.
	maxLoggedBodyBytes = 200
)

// validNetworkModes defines the set of valid ECS network modes
var validNetworkModes = map[string]bool{
	"awsvpc":  true,
	"bridge":  true,
	"host":    true,
	"none":    true,
	"default": true,
}

func buildMetadataForK8sPlatform(mapping map[string]interface{}) {
	k8sVersion := env.Get(k8sVersionEnvVar)
	podUid := env.Get(podUidEnvVar)
	appMeshControllerVersion := env.Get(appMeshControllerVersionEnvVar)

	// TODO: Add EKS cluster info when available
	if k8sVersion != "" && podUid != "" && appMeshControllerVersion != "" {
		mapping[k8sPlatformInfoKey] = map[string]interface{}{
			k8sVersionKey:               k8sVersion,
			podUidKey:                   podUid,
			appMeshControllerVersionKey: appMeshControllerVersion,
		}

		// Since IMDS is not accessible from inside ECS, making below 2 calls only on EKS platform.
		// Fetch AZ from EC2 instance metadata if possible.
		if availabilityZone, err := getEc2InstanceMetadata(azQuery); err != nil {
			log.Warnf("Couldn't determine the AZ due to: %v", err)
		} else if availabilityZone != "" {
			mapping[AvailabilityZoneKey] = availabilityZone
		}
		// Fetch AZ ID info as AZ can map differently for each account but AZ IDs are the same for
		// every account https://docs.aws.amazon.com/ram/latest/userguide/working-with-az-ids.html
		if availabilityZoneID, err := getEc2InstanceMetadata(azIDQuery); err != nil {
			// Just log info if we can't get this information
			log.Warnf("Couldn't determine the AZ ID due to: %v", err)
		} else if availabilityZoneID != "" {
			mapping[AvailabilityZoneIDKey] = availabilityZoneID
		}
	}
}

func buildMetadataForEcsPlatform(mapping map[string]interface{}) {
	// ECS platform information

	// Networks info: supportedIPFamilies, it's not an ECS only info, for others we may also need to set this
	supportedIPFamilies := ""

	ecsLaunchType := env.Get(ecsExecutionEnvVar)
	if ecsLaunchType != "" {
		ecsMetadata := map[string]interface{}{
			ecsLaunchTypeKey: ecsLaunchType,
		}

		ecsContainerInstanceArn := env.Get(ecsContainerInstanceArnEnvVar)
		if ecsContainerInstanceArn != "" {
			ecsMetadata[ecsContainerInstanceArnKey] = ecsContainerInstanceArn
		}

		// Look for V4 URI first and fallback on V3 URI
		ecsContainerMetadataUri := env.Or(ecsContainerMetadataUriV4Env, env.Get(ecsContainerMetadataUriEnv))
		// Get ECS container metadata. /task is fetched once and used for both the
		// task fields and supportedIPFamilies.
		if ecsContainerMetadataUri != "" {
			taskMetadata := getEcsContainerMetadata(ecsContainerMetadataUri+ecsContainerMetadataTaskPath, ecsMetadata)
			getEcsEnvoyContainerMetadata(ecsContainerMetadataUri, ecsMetadata)
			supportedIPFamilies = supportedIPFamiliesFromTaskMetadata(taskMetadata)
		}
		// The AZ info is available from ECS container metadata itself
		if availabilityZone, exists := ecsMetadata[AvailabilityZoneKey]; exists {
			mapping[AvailabilityZoneKey] = availabilityZone
			delete(ecsMetadata, AvailabilityZoneKey)
		}
		// The AZ ID info is available from ECS container metadata itself
		if availabilityZoneID, exists := ecsMetadata[AvailabilityZoneIDKey]; exists {
			mapping[AvailabilityZoneIDKey] = availabilityZoneID
			delete(ecsMetadata, AvailabilityZoneIDKey)
		}

		// Build SupportedIPFamilies info in platform
		if supportedIPFamilies != "" {
			mapping[supportedIPFamiliesKey] = supportedIPFamilies
		}
		mapping[ecsPlatformInfoKey] = ecsMetadata
	}
}

func buildMetadataFromSystemInfo(mapping map[string]interface{}) {
	// System information
	systemInfo := make(map[string]interface{})
	if platform, err := RunCommand("uname", "-p"); err != nil {
		log.Errorf("Unable to get system platform info: %v", err)
	} else {
		systemInfo[sysPlatformKey] = platform
	}
	if kernelVersion, err := RunCommand("uname", "-r"); err != nil {
		log.Errorf("Unable to get system kernel version: %v", err)
	} else {
		systemInfo[sysKernelVersionKey] = kernelVersion
	}

	if len(systemInfo) > 0 {
		mapping[systemInfoKey] = systemInfo
	}
}

func BuildMetadata() (*map[string]interface{}, error) {
	md := make(map[string]interface{})
	mapping := make(map[string]interface{})

	buildMetadataForK8sPlatform(mapping)
	buildMetadataForEcsPlatform(mapping)
	buildMetadataFromSystemInfo(mapping)

	if fipsModeEnabled, err := env.TruthyOrElse("APPNET_FIPS_MODE_ENABLED", false); err != nil {
		log.Warnf("Could not parse value for APPNET_FIPS_MODE_ENABLED: %v", err)
		return nil, err
	} else if fipsModeEnabled {
		mapping[fipsModeEnabledKey] = fipsModeEnabled
	}

	if len(mapping) != 0 {
		md[metadataNamespace] = mapping
	}

	return &md, nil
}

func GetZoneId(metadata *structpb.Struct) string {
	if metadata == nil {
		return ""
	}
	metadataMap := metadata.AsMap()
	if mapping := metadataMap[metadataNamespace]; mapping != nil {
		if zoneId, ok := mapping.(map[string]interface{})[AvailabilityZoneIDKey].(string); ok {
			return zoneId
		}
	}
	return ""
}

// getEcsContainerMetadata fetches the TMDS task metadata from uri, copies the
// task fields into ecsMetadata and returns the task metadata (nil if no JSON
// object was received). A response without a non-empty Containers array is
// retried; if every attempt lacks it, the task fields from the last response
// are still used.
func getEcsContainerMetadata(uri string, ecsMetadata map[string]interface{}) map[string]interface{} {
	metadataMap, err := getEcsMetadata(uri, requireContainers, tmdsTaskRetry)
	if metadataMap == nil {
		log.Warnf("Failed generating ECS platform info from ECS metadata: %v", err)
		return nil
	}
	if err != nil {
		log.Warnf("Using incomplete ECS task metadata: %v", err)
	}

	// For reference on all the information that is returned from the task metadata endpoint, see
	// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4.html
	// Here we only pick the ones that are needed.
	if ecsClusterArn, exists := metadataMap["Cluster"]; exists {
		ecsMetadata[ecsClusterArnKey] = ecsClusterArn
	}
	if ecsTaskArn, exists := metadataMap["TaskARN"]; exists {
		ecsMetadata[ecsTaskArnKey] = ecsTaskArn
	}
	if availabilityZone, exists := metadataMap["AvailabilityZone"]; exists {
		ecsMetadata[AvailabilityZoneKey] = availabilityZone
	}
	if availabilityZoneID, exists := metadataMap["AvailabilityZoneID"]; exists {
		ecsMetadata[AvailabilityZoneIDKey] = availabilityZoneID
	}
	return metadataMap
}

// getEcsEnvoyContainerMetadata fetches this container's TMDS metadata from uri
// and copies its CPU and Memory limits into ecsMetadata. A response without a
// Limits object is retried. A missing limit is omitted.
func getEcsEnvoyContainerMetadata(uri string, ecsMetadata map[string]interface{}) {
	metadataMap, err := getEcsMetadata(uri, requireLimits, tmdsContainerRetry)
	if err != nil {
		log.Warnf("Unable to get ECS envoy container metadata: %v", err)
		return
	}

	// For reference on all the information that is returned from the task metadata endpoint, see
	// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-metadata-endpoint-v4.html
	// Here we only pick the ones that are needed.
	limits := metadataMap["Limits"].(map[string]interface{}) // checked by requireLimits
	for limitKey, metadataKey := range map[string]string{"CPU": ecsEnvoyContainerCpuLimit, "Memory": ecsEnvoyContainerMemoryLimit} {
		value, exists := limits[limitKey]
		if !exists || value == nil {
			continue
		}
		if formatted := fmt.Sprintf("%v", value); formatted != "" {
			ecsMetadata[metadataKey] = formatted
		}
	}
}

func requireContainers(metadataMap map[string]interface{}) error {
	if containers, isArray := metadataMap["Containers"].([]interface{}); !isArray || len(containers) == 0 {
		return errors.New("response has no Containers")
	}
	return nil
}

func requireLimits(metadataMap map[string]interface{}) error {
	if _, isObject := metadataMap["Limits"].(map[string]interface{}); !isObject {
		return errors.New("response has no Limits object")
	}
	return nil
}

// getEcsMetadata fetches a JSON object from the TMDS endpoint uri, retrying as
// set by policy. It retries transport errors, 429 and 5xx responses, bodies
// that are not a JSON object, and objects for which complete returns an error.
// On success it returns the object and nil. Otherwise it returns the last JSON
// object it received (nil if none) and the last error.
func getEcsMetadata(uri string, complete func(map[string]interface{}) error, policy tmdsRetryPolicy) (map[string]interface{}, error) {
	ctx, cancel := context.WithTimeout(context.Background(), policy.budget)
	defer cancel()

	attempts := len(policy.backoffs) + 1
	var lastObject map[string]interface{}
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		if attempt > 1 {
			if !waitOrDone(ctx, policy.backoffs[attempt-2]) {
				return lastObject, fmt.Errorf("%v (gave up after %d of %d attempts: time budget used)", err, attempt-1, attempts)
			}
		}
		var metadataMap map[string]interface{}
		var retryable bool
		metadataMap, retryable, err = fetchTmdsObject(ctx, uri)
		if err == nil {
			lastObject = metadataMap
			if complete != nil {
				err = complete(metadataMap)
			}
		}
		if err == nil {
			return metadataMap, nil
		}
		log.Warnf("TMDS request to %s failed (attempt %d/%d): %v", uri, attempt, attempts, err)
		if !retryable {
			return lastObject, err
		}
	}
	return lastObject, err
}

// waitOrDone waits for d. It returns true if ctx is still live afterwards, and
// false if ctx is done first or by the time d has passed.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		// When ctx expires at the same moment, select can pick either case. Check
		// again so the next attempt does not start with an expired budget.
		return ctx.Err() == nil
	}
}

// isRetryableStatus reports whether a TMDS response status may succeed on retry:
// 429 (throttled), 5xx, and 404. Other 4xx statuses (for example 400) are final.
//
// The ECS agent returns 404 when its state has no entry yet for the endpoint ID
// in the URI (agent/handlers/v4/tmdsstate.go). For a running envoy this should
// not last, but it cannot be ruled out (for example around an ECS agent
// restart), and the Fargate TMDS implementation is not public. A 404 returns at
// once, so retrying it costs only the backoffs, while giving up loses the
// metadata for the envoy's whole lifetime.
func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusNotFound || status >= 500
}

// fetchTmdsObject makes one GET request to uri and decodes the body as a JSON
// object. On failure it also reports whether a retry may succeed.
func fetchTmdsObject(ctx context.Context, uri string) (map[string]interface{}, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, tmdsAttemptTimeout)
	defer cancel()
	request, err := client.CreateStandardAgentHttpRequest(http.MethodGet, uri, nil)
	if err != nil {
		return nil, false, err
	}
	response, err := tmdsHttpClient.Do(request.WithContext(attemptCtx))
	if err != nil {
		return nil, true, err
	}
	defer response.Body.Close()
	// Read one byte past the limit to tell a body that is exactly at the limit
	// from one that is larger.
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxTmdsBodyBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("unable to read response: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		return nil, isRetryableStatus(response.StatusCode),
			fmt.Errorf("status %d, body: %q", response.StatusCode, truncateForLog(responseBody))
	}
	if len(responseBody) > maxTmdsBodyBytes {
		// A retry returns the same body, so do not retry.
		return nil, false, fmt.Errorf("response too large (over %d bytes)", maxTmdsBodyBytes)
	}
	var metadataMap map[string]interface{}
	if err := json.Unmarshal(responseBody, &metadataMap); err != nil {
		return nil, true, fmt.Errorf("unable to parse response: %v, body: %q", err, truncateForLog(responseBody))
	}
	if metadataMap == nil {
		return nil, true, errors.New("response body is JSON null")
	}
	return metadataMap, true, nil
}

func truncateForLog(body []byte) string {
	if len(body) > maxLoggedBodyBytes {
		return string(body[:maxLoggedBodyBytes]) + "...(truncated)"
	}
	return string(body)
}

// supportedIPFamiliesFromTaskMetadata derives supportedIPFamilies from TMDS task
// metadata. It returns "" when they cannot be determined (including when
// metadataMap is nil).
func supportedIPFamiliesFromTaskMetadata(metadataMap map[string]interface{}) string {
	if metadataMap == nil {
		log.Warnf("Failed generating SupportedIPFamilies info: no ECS task metadata")
		return ""
	}
	containersArray, isArray := metadataMap["Containers"].([]interface{})
	if !isArray || len(containersArray) == 0 {
		log.Warnf("Containers info not found in ECS metadata: %v", metadataMap)
		return ""
	}

	// Determine network mode by iterating through all containers to find a valid one
	networkMode := getNetworkModeFromContainers(containersArray)
	if networkMode == "" {
		log.Warnf("Unable to determine network mode from any container in ECS metadata")
		return ""
	}

	switch networkMode {
	case "awsvpc":
		// In awsvpc mode all containers share the task ENI, so every container that has
		// network info reports the same IP address families. Use the first one that has
		// addresses; containers without network info are skipped.
		for _, container := range containersArray {
			if ipFamilies, _ := ipFamiliesOfContainer(container); ipFamilies != "" {
				return ipFamilies
			}
		}
		log.Warnf("Neither IPv4 or IPv6 addresses are found in any container in ECS metadata")
		return ""
	case "bridge":
		// In bridge mode however, TMDS will always just return IPv4 addresses for application container
		// therefore, we need to lookup the Pause container to determine the complete set of IP addresses
		pauseContainer := findContainerByType(containersArray, "CNI_PAUSE")
		if pauseContainer == nil {
			log.Warnf("CNI_PAUSE container not found in the containers from ECS metadata in bridge mode")
			return ""
		}
		return getIPFamiliesForBridgeMode(pauseContainer, containersArray)
	default:
		log.Warnf("Unsupported network mode: %s returned from containers metadata", networkMode)
		return ""
	}
}

func getNetworkModeFromContainers(containers []interface{}) string {
	// Iterate through all containers to find a valid NetworkMode
	for _, container := range containers {
		containerMap, isMap := container.(map[string]interface{})
		if !isMap {
			continue
		}
		networksArray, isArray := containerMap["Networks"].([]interface{})
		if !isArray {
			continue
		}
		// Iterate through all networks within this container
		for _, network := range networksArray {
			networkMap, isMap := network.(map[string]interface{})
			if !isMap {
				continue
			}
			// Check if it's one of the valid network modes
			if networkMode, isString := networkMap["NetworkMode"].(string); isString && validNetworkModes[networkMode] {
				return networkMode
			}
		}
	}
	return ""
}

func findContainerByType(containers []interface{}, containerType string) interface{} {
	for _, container := range containers {
		containerMap, isMap := container.(map[string]interface{})
		if !isMap {
			continue
		}
		if t, isString := containerMap["Type"].(string); isString && t == containerType {
			return container
		}
	}
	return nil
}

func getIPFamiliesFromContainer(containerInfo interface{}) string {
	ipFamilies, reason := ipFamiliesOfContainer(containerInfo)
	if ipFamilies == "" {
		log.Warnf("%s: %v", reason, containerInfo)
	}
	return ipFamilies
}

// ipFamiliesOfContainer returns the IP address families in a container's
// Networks, or "" and the reason none were found.
func ipFamiliesOfContainer(containerInfo interface{}) (string, string) {
	containerMap, isMap := containerInfo.(map[string]interface{})
	if !isMap {
		return "", "Container info in ECS metadata is not an object"
	}
	networksArray, isArray := containerMap["Networks"].([]interface{})
	if !isArray || len(networksArray) == 0 {
		return "", "Networks info not found in container info in ECS metadata"
	}

	hasIPv4Addresses := false
	hasIPv6Addresses := false
	for _, network := range networksArray {
		networkMap, isMap := network.(map[string]interface{})
		if !isMap {
			continue
		}
		if addresses, isArray := networkMap["IPv4Addresses"].([]interface{}); isArray && len(addresses) > 0 {
			hasIPv4Addresses = true
		}
		if addresses, isArray := networkMap["IPv6Addresses"].([]interface{}); isArray && len(addresses) > 0 {
			hasIPv6Addresses = true
		}
	}

	if hasIPv4Addresses && hasIPv6Addresses {
		return "ALL", ""
	}
	if hasIPv4Addresses {
		return "IPv4_ONLY", ""
	}
	if hasIPv6Addresses {
		return "IPv6_ONLY", ""
	}
	return "", "Neither IPv4 or IPv6 addresses are found in ECS metadata container Networks"
}

func getIPFamiliesForBridgeMode(pauseContainer interface{}, allContainers []interface{}) string {
	// First check what IP families the pause container has
	pauseContainerIPFamilies := getIPFamiliesFromContainer(pauseContainer)

	if pauseContainerIPFamilies == "IPv4_ONLY" {
		return pauseContainerIPFamilies
	}

	if pauseContainerIPFamilies == "ALL" {
		// Pause container has both IPv4 and IPv6 even in IPv6_only mode, we need to additionally check APPNET_CONTAINER_IP_MAPPING
		// to determine if it's IPv6_only or dual stack mode.
		appnetContainerIpMapping := env.Get("APPNET_CONTAINER_IP_MAPPING")
		if appnetContainerIpMapping == "" {
			log.Warnf("APPNET_CONTAINER_IP_MAPPING environment variable not found")
			return pauseContainerIPFamilies // Default to ALL if mapping is not available
		}

		// Parse the Appnet Container IP mapping Json
		var ipMapping map[string]string
		if err := json.Unmarshal([]byte(appnetContainerIpMapping), &ipMapping); err != nil {
			log.Warnf("Failed to parse APPNET_CONTAINER_IP_MAPPING: %v", err)
			return "ALL" // Default to ALL if parsing fails
		}

		// Get the first container IP type from the mapping
		for _, ipAddress := range ipMapping {
			if isIPv6Address(ipAddress) {
				return "IPv6_ONLY"
			} else {
				return "ALL"
			}
		}

		log.Warnf("No containers found in APPNET_CONTAINER_IP_MAPPING")
		return "ALL" // Default to ALL if no containers in mapping
	}

	// For other cases (IPv6_ONLY or empty), return as is
	return pauseContainerIPFamilies
}

// isIPv6Address checks if the given IP address is IPv6
func isIPv6Address(ipAddress string) bool {
	ip := net.ParseIP(ipAddress)
	return ip != nil && ip.To4() == nil
}

func getEc2InstanceMetadata(query string) (string, error) {
	httpClient := client.CreateDefaultHttpClient()
	// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html
	// EC2 Instance Metadata url to get the token: http://169.254.169.254/latest/api/token
	token := ""
	tokenRequestUrl := env.Or(ec2MetadataUriEnvForTesting, ec2MetadataHost) + ec2MetadataTokenResource
	tokenRequest, err := client.CreateStandardAgentHttpRequest(http.MethodPut, tokenRequestUrl, nil)
	if err != nil {
		log.Debugf("unable to create http request: %v. request url: %s", err, tokenRequestUrl)
	} else {
		// Setting token expiry time to just 2 seconds instead of default 21600 seconds
		tokenRequest.Header.Add(ec2ImdsTokenTtlHeader, "2")
		tokenResponse, err := httpClient.Do(tokenRequest)
		if err != nil || tokenResponse == nil || tokenResponse.Body == nil {
			log.Debugf("unable to make a put call to EC2 Instance Metadata, request url: %s, error: %s "+
				"to fetch the instance metadata token. Falling back to insure way of calling EC2 Instance Metadata.",
				tokenRequestUrl, err)
		} else {
			defer tokenResponse.Body.Close()
			if tokenResponse.StatusCode != 200 {
				log.Debugf("unable to make a put call to EC2 Instance Metadata, request url: %s, code: %s "+
					"to fetch the instance metadata token. Falling back to insure way of calling EC2 Instance Metadata.",
					tokenRequestUrl, strconv.Itoa(tokenResponse.StatusCode))
			} else if responseBody, err := io.ReadAll(tokenResponse.Body); err != nil {
				log.Debugf("unable to make a put call to EC2 Instance Metadata, request url: %s, error: %s "+
					"to fetch the instance metadata token. Falling back to insure way of calling EC2 Instance Metadata.",
					tokenRequestUrl, err)
			} else {
				log.Debugf("Successfully obtained token to make secure call to EC2 Instance Metadata")
				token = string(responseBody)
			}
		}
	}
	// EC2 Instance Metadata url: http://169.254.169.254/latest/meta-data/
	requestUrl := env.Or(ec2MetadataUriEnvForTesting, ec2MetadataHost) + "/latest/meta-data/" + query
	imdsRequest, err := client.CreateStandardAgentHttpRequest(http.MethodGet, requestUrl, nil)
	if err != nil {
		return "", fmt.Errorf("unable to create http request: %v. request url: %s", err, requestUrl)
	}
	if token != "" {
		imdsRequest.Header.Add(ec2ImdsTokenHeader, token)
	}
	response, err := httpClient.Do(imdsRequest)
	if err != nil {
		return "", fmt.Errorf("unable to query from IMDSv1, request url: %s, error: %s", requestUrl, err)
	}
	defer response.Body.Close()
	if responseBody, err := io.ReadAll(response.Body); err != nil {
		return "", fmt.Errorf("unable to read EC2 instance metadata for query %s: %v", query, err)
	} else {
		return string(responseBody), nil
	}
}

func RunCommand(name string, args ...string) (string, error) {
	var out bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout = &out
	err := cmd.Run()
	return strings.TrimSuffix(out.String(), "\n"), err
}
