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

package healthcheck

import (
	"fmt"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-app-mesh-agent/agent/config"
	"github.com/aws/aws-app-mesh-agent/agent/internal/netlistenertest"
	"github.com/aws/aws-app-mesh-agent/agent/messagesources"

	"github.com/stretchr/testify/assert"
	gjson "github.com/tidwall/gjson"
	rate "golang.org/x/time/rate"
)

func TestHealthCheckServerHandler(t *testing.T) {
	statusSinceTime := time.Now()
	healthStatus := HealthStatus{
		HealthStatus:                          "HEALTHY",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
		EnvoyReadinessState:                   "INITIALIZED",
		InitialConfigUpdateStatus:             "UPDATE_SUCCESSFUL",
	}
	healthStatusHandler := HealthStatusHandler{
		HealthStatus: &healthStatus,
		Limiter:      rate.NewLimiter(config.TPS_LIMIT, config.BURST_TPS_LIMIT),
	}

	srv := httptest.NewServer(http.HandlerFunc(healthStatusHandler.EnvoyStatus))
	defer srv.Close()

	res, _ := http.Get(srv.URL)
	defer res.Body.Close()

	respBody, _ := ioutil.ReadAll(res.Body)
	respString := string(respBody)

	assert.Equal(t, "HEALTHY", gjson.Get(respString, "healthStatus").String())
	assert.Equal(t, "LIVE", gjson.Get(respString, "envoyState").String())
	assert.Equal(t, "CONNECTED", gjson.Get(respString, "managementServerConnectionStatus").String())
	assert.Equal(t, "INITIALIZED", gjson.Get(respString, "envoyReadinessState").String())
	assert.Equal(t, "UPDATE_SUCCESSFUL", gjson.Get(respString, "initialConfigUpdateStatus").String())
}

func TestHealthUpdater(t *testing.T) {
	os.Setenv("ENVOY_ADMIN_MODE", "tcp")
	defer os.Unsetenv("ENVOY_ADMIN_MODE")

	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "0")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")

	os.Setenv("HC_POLL_INTERVAL_MS", "2000")
	defer os.Unsetenv("HC_POLL_INTERVAL_MS")
	var healthStatus HealthStatus
	var agentConfig config.AgentConfig

	agentConfig.SetDefaults()

	mux := http.NewServeMux()
	readyResponse := "LIVE"
	mux.HandleFunc(agentConfig.EnvoyReadyUrl, func(res http.ResponseWriter, req *http.Request) {
		fmt.Fprintln(res, readyResponse)
	})

	statsResponse := `{ "stats": [ { "name": "control_plane.connected_state", "value": 1 } ] }`
	mux.HandleFunc(agentConfig.EnvoyServerStatsUrl, func(res http.ResponseWriter, req *http.Request) {
		fmt.Fprintln(res, statsResponse)
	})

	srv := httptest.NewUnstartedServer(mux)
	defer srv.Close()

	// Create a new listener to listen on Envoy Admin Port
	var envoyListenCtx netlistenertest.ListenContext
	err := envoyListenCtx.CreateEnvoyAdminListener(&agentConfig)
	assert.Nil(t, err)
	defer envoyListenCtx.Close()

	// Close the httptest listener as it listens on port 80 by default
	err = srv.Listener.Close()
	assert.Nil(t, err)

	// Attach the new listener to the httptest server
	srv.Listener = *envoyListenCtx.Listener
	srv.Start()

	var messageSources messagesources.MessageSources
	messageSources.SetupChannels()

	// Emulate the agent polling the Envoy process and writing the process data to the channels
	agentTicker := time.NewTicker(100 * time.Millisecond)
	defer agentTicker.Stop()

	done := make(chan bool)
	defer close(done)

	go func() {
		for {
			select {
			case <-agentTicker.C:
				messageSources.SetPid(21)
				messageSources.SetProcessRestartCount(3)
				messageSources.SetProcessState(true)
			case <-done:
				return
			}
		}
	}()

	start := time.Now()
	go healthStatus.StartHealthCheck(start, agentConfig, &messageSources)

	// Wait for 5 seconds
	time.Sleep(5 * time.Second)
	minAgentUptime := 4.00
	agentUptime, _ := strconv.ParseFloat(healthStatus.AgentUptime[:len(healthStatus.AgentUptime)-1], 64)
	// Assert agent has been up for about 5 seconds
	assert.GreaterOrEqual(t, agentUptime, minAgentUptime)

	assert.Equal(t, "21", healthStatus.EnvoyPid)
	assert.Equal(t, "3", healthStatus.EnvoyRestartCount)
	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
	assert.Equal(t, "LIVE", healthStatus.EnvoyState)
	assert.Equal(t, "CONNECTED", healthStatus.ManagementServerConnectionStatus)
}

func TestComputeHealthCheck_EnvoyLive_Healthy(t *testing.T) {
	statusSinceTime := time.Now()
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_EnvoyUnreachable_UnHealthy(t *testing.T) {
	statusSinceTime := time.Now()
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "UNREACHABLE",
		ManagementServerConnectionStatus:      "CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "UNHEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_EnvoyUnInitialized_UnHealthy(t *testing.T) {
	statusSinceTime := time.Now()
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "INITIALIZING",
		ManagementServerConnectionStatus:      "CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "UNHEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_EnvoyDisconnected_Healthy(t *testing.T) {
	statusSinceTime := time.Now().Add(-time.Minute * 30)
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "NOT_CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_EnvoyDisconnected_UnHealthy(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "0")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	statusSinceTime := time.Now().Add(-time.Hour * 24 * 30)
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "NOT_CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "UNHEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_EnvoyDisconnected_RelayMode_Healthy(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "1")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	statusSinceTime := time.Now().Add(-time.Hour * 24 * 30)
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "NOT_CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_InitialConfigUpdateFailed(t *testing.T) {
	statusSinceTime := time.Now().Add(-time.Hour * 24 * 30)
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
		InitialConfigUpdateStatus:             "UPDATE_FAILED",
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "UNHEALTHY", healthStatus.HealthStatus)
}

func TestComputeHealthCheck_InitialConfigUpdateSuccessful(t *testing.T) {
	statusSinceTime := time.Now().Add(-time.Hour * 24 * 30)
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
		InitialConfigUpdateStatus:             "UPDATE_SUCCESSFUL",
	}
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	healthStatus.computeHealthCheck(agentConfig)

	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
}

func TestComputeEnvoyReadinessState_NoFailedStats(t *testing.T) {
	responseString := "{\"stats\":[{\"name\":\"control_plane.connected_state\",\"value\":0}]}"
	healthStatus := HealthStatus{
		HealthStatus:                     "",
		EnvoyState:                       "LIVE",
		ManagementServerConnectionStatus: "CONNECTED",
		EnvoyReadinessState:              "NOT_INITIALIZED",
	}
	healthStatus.computeEnvoyReadinessState(responseString)
	assert.Equal(t, "UPDATE_SUCCESSFUL", healthStatus.InitialConfigUpdateStatus)
	assert.Equal(t, "INITIALIZED", healthStatus.EnvoyReadinessState)
}

func TestComputeEnvoyReadinessState_ZeroFailedStats(t *testing.T) {
	responseString := "{\"stats\":[{\"name\":\"listener_manager.listener_create_failure\",\"value\":0}]}"
	healthStatus := HealthStatus{
		HealthStatus:                     "",
		EnvoyState:                       "LIVE",
		ManagementServerConnectionStatus: "CONNECTED",
		EnvoyReadinessState:              "NOT_INITIALIZED",
	}
	healthStatus.computeEnvoyReadinessState(responseString)
	assert.Equal(t, "UPDATE_SUCCESSFUL", healthStatus.InitialConfigUpdateStatus)
	assert.Equal(t, "INITIALIZED", healthStatus.EnvoyReadinessState)
}

func TestComputeEnvoyReadinessState_FailedStats(t *testing.T) {
	responseString := "{\"stats\":[{\"name\":\"listener_manager.listener_create_failure\",\"value\":3}]}"
	healthStatus := HealthStatus{
		HealthStatus:                     "",
		EnvoyState:                       "LIVE",
		ManagementServerConnectionStatus: "CONNECTED",
		EnvoyReadinessState:              "NOT_INITIALIZED",
	}
	healthStatus.computeEnvoyReadinessState(responseString)
	assert.Equal(t, "UPDATE_FAILED", healthStatus.InitialConfigUpdateStatus)
	assert.Equal(t, "INITIALIZED", healthStatus.EnvoyReadinessState)
}

func TestComputeEnvoyReadinessState_FailedStats_AfterInitialization(t *testing.T) {
	responseString := "{\"stats\":[{\"name\":\"listener_manager.listener_create_failure\",\"value\":3}]}"
	healthStatus := HealthStatus{
		HealthStatus:                     "",
		EnvoyState:                       "LIVE",
		ManagementServerConnectionStatus: "CONNECTED",
		EnvoyReadinessState:              "INITIALIZED",
		InitialConfigUpdateStatus:        "UPDATE_SUCCESSFUL",
	}
	healthStatus.computeEnvoyReadinessState(responseString)
	assert.Equal(t, "UPDATE_SUCCESSFUL", healthStatus.InitialConfigUpdateStatus)
	assert.Equal(t, "INITIALIZED", healthStatus.EnvoyReadinessState)
}

func TestComputeManagementServerConnectionStatus_EnvoyDisconnected(t *testing.T) {
	responseString := "{\"stats\":[{\"name\":\"control_plane.connected_state\",\"value\":0}]}"

	startTime := time.Now()
	healthStatus := HealthStatus{
		HealthStatus:                     "",
		EnvoyState:                       "LIVE",
		ManagementServerConnectionStatus: "CONNECTED",
	}

	healthStatus.computeManagementServerConnectionStatus(responseString)

	actualDisconnectedTimestamp := *healthStatus.ManagementServerDisconnectedTimestamp
	assert.Equal(t, "NOT_CONNECTED", healthStatus.ManagementServerConnectionStatus)
	// Verify that the disconnected timestamp is set and recent
	assert.True(t, actualDisconnectedTimestamp.After(startTime))
}

func TestComputeManagementServerConnectionStatus_EnvoyConnected(t *testing.T) {
	responseString := "{\"stats\":[{\"name\":\"control_plane.connected_state\",\"value\":1}]}"

	statusSinceTime := time.Now()
	healthStatus := HealthStatus{
		HealthStatus:                          "",
		EnvoyState:                            "LIVE",
		ManagementServerConnectionStatus:      "NOT_CONNECTED",
		ManagementServerDisconnectedTimestamp: &statusSinceTime,
	}

	healthStatus.computeManagementServerConnectionStatus(responseString)

	assert.Equal(t, "CONNECTED", healthStatus.ManagementServerConnectionStatus)
	assert.True(t, healthStatus.ManagementServerDisconnectedTimestamp == nil)
}

func TestComputeHealthCheck_EnvoyLive_NoStatsYet_DoesNotPanic(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "0")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()
	agentStartTime := time.Now()

	// '/ready' reported LIVE, but no '/stats' call has succeeded yet: only the initial state is set.
	var healthStatus HealthStatus
	healthStatus.initialize(agentConfig, agentStartTime)
	healthStatus.EnvoyState = "LIVE"

	assert.NotPanics(t, func() { healthStatus.computeHealthCheck(agentConfig) })

	// Not yet connected since agent start, so the HC_DISCONNECTED_TIMEOUT_S grace period applies.
	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
	assert.Equal(t, "NOT_CONNECTED", healthStatus.ManagementServerConnectionStatus)
	assert.Equal(t, agentStartTime, *healthStatus.ManagementServerDisconnectedTimestamp)
}

func TestInitialize_SetsValidStartingState(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "0")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()
	agentStartTime := time.Now()

	var healthStatus HealthStatus
	healthStatus.initialize(agentConfig, agentStartTime)
	assert.Equal(t, NOT_INITIALIZED, healthStatus.EnvoyReadinessState)
	assert.Equal(t, "NOT_CONNECTED", healthStatus.ManagementServerConnectionStatus)
	assert.Equal(t, agentStartTime, *healthStatus.ManagementServerDisconnectedTimestamp)

	// The first '/stats' showing a connection clears the starting disconnect time.
	healthStatus.computeManagementServerConnectionStatus(
		`{ "stats": [ { "name": "control_plane.connected_state", "value": 1 } ] }`)
	assert.Equal(t, "CONNECTED", healthStatus.ManagementServerConnectionStatus)
	assert.Nil(t, healthStatus.ManagementServerDisconnectedTimestamp)
}

func TestInitialize_RelayMode_LeavesConnectionStateUnset(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "1")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	var healthStatus HealthStatus
	healthStatus.initialize(agentConfig, time.Now())
	assert.Equal(t, NOT_INITIALIZED, healthStatus.EnvoyReadinessState)
	assert.Equal(t, "", healthStatus.ManagementServerConnectionStatus)
	assert.Nil(t, healthStatus.ManagementServerDisconnectedTimestamp)
}

func TestComputeHealthStatus_ReadyLiveStatsUnreachable_DoesNotPanic(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "0")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	readySrv := httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
		fmt.Fprintln(res, "LIVE")
	}))
	defer readySrv.Close()

	// A server that is already closed, so the '/stats' call fails
	statsSrv := httptest.NewServer(http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {}))
	statsUrl := statsSrv.URL + "/stats"
	statsSrv.Close()

	var pollData EnvoyEndpointHttpData
	pollData.client = &http.Client{Timeout: healthCheckHttpClientTimeout}
	pollData.readyReq, _ = http.NewRequest(http.MethodGet, readySrv.URL+"/ready", nil)
	pollData.statsReq, _ = http.NewRequest(http.MethodGet, statsUrl, nil)
	pollData.agentStartTime = time.Now()

	var messageSources messagesources.MessageSources
	messageSources.SetupChannels()

	var healthStatus HealthStatus
	healthStatus.initialize(agentConfig, pollData.agentStartTime)

	assert.NotPanics(t, func() { healthStatus.computeHealthStatus(&pollData, &messageSources, agentConfig) })
	assert.Equal(t, "LIVE", healthStatus.EnvoyState)
	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
}

func TestHealthCheckPollSchedule_Disabled(t *testing.T) {
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()
	jitter := 20 * time.Millisecond
	start := time.Now()

	schedule := newHealthCheckPollSchedule(agentConfig, jitter, start)

	assert.False(t, schedule.inStartupPhase)
	assert.Equal(t, agentConfig.HcPollInterval+jitter, schedule.currentInterval())
	assert.False(t, schedule.update("PRE_INITIALIZING", start.Add(time.Second)))
	assert.False(t, schedule.update(LIVE, start.Add(2*time.Second)))
	assert.Equal(t, agentConfig.HcPollInterval+jitter, schedule.currentInterval())
}

func TestHealthCheckPollSchedule_SwitchesWhenEnvoyIsLive(t *testing.T) {
	os.Setenv("HC_STARTUP_POLL_INTERVAL_MS", "200")
	defer os.Unsetenv("HC_STARTUP_POLL_INTERVAL_MS")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()
	jitter := 20 * time.Millisecond
	start := time.Now()

	schedule := newHealthCheckPollSchedule(agentConfig, jitter, start)

	assert.True(t, schedule.inStartupPhase)
	assert.Equal(t, 200*time.Millisecond, schedule.currentInterval())

	// Not LIVE yet: stay in the startup phase
	assert.False(t, schedule.update("PRE_INITIALIZING", start.Add(time.Second)))
	assert.False(t, schedule.update("UNREACHABLE", start.Add(2*time.Second)))
	assert.Equal(t, 200*time.Millisecond, schedule.currentInterval())

	// First LIVE ends the startup phase
	assert.True(t, schedule.update(LIVE, start.Add(3*time.Second)))
	assert.False(t, schedule.inStartupPhase)
	assert.Equal(t, agentConfig.HcPollInterval+jitter, schedule.currentInterval())

	// The startup phase never starts again, even if Envoy stops being LIVE
	assert.False(t, schedule.update("UNREACHABLE", start.Add(4*time.Second)))
	assert.False(t, schedule.update(LIVE, start.Add(5*time.Second)))
	assert.Equal(t, agentConfig.HcPollInterval+jitter, schedule.currentInterval())
}

func TestHealthCheckPollSchedule_SwitchesAtMaxDuration(t *testing.T) {
	os.Setenv("HC_STARTUP_POLL_INTERVAL_MS", "500")
	os.Setenv("HC_STARTUP_POLL_MAX_DURATION_S", "30")
	defer os.Unsetenv("HC_STARTUP_POLL_INTERVAL_MS")
	defer os.Unsetenv("HC_STARTUP_POLL_MAX_DURATION_S")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()
	jitter := 20 * time.Millisecond
	start := time.Now()

	schedule := newHealthCheckPollSchedule(agentConfig, jitter, start)
	assert.Equal(t, 500*time.Millisecond, schedule.currentInterval())

	assert.False(t, schedule.update("PRE_INITIALIZING", start.Add(29*time.Second)))
	assert.Equal(t, 500*time.Millisecond, schedule.currentInterval())

	assert.True(t, schedule.update("PRE_INITIALIZING", start.Add(30*time.Second)))
	assert.Equal(t, agentConfig.HcPollInterval+jitter, schedule.currentInterval())
}

func TestPollEnvoyHealth_StartupPhaseThenSteadyInterval(t *testing.T) {
	os.Setenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS", "0")
	os.Setenv("HC_POLL_INTERVAL_MS", "2000")
	os.Setenv("HC_STARTUP_POLL_INTERVAL_MS", "100")
	defer os.Unsetenv("APPNET_ENABLE_RELAY_MODE_FOR_XDS")
	defer os.Unsetenv("HC_POLL_INTERVAL_MS")
	defer os.Unsetenv("HC_STARTUP_POLL_INTERVAL_MS")
	var agentConfig config.AgentConfig
	agentConfig.SetDefaults()

	// Envoy reports LIVE from the 3rd '/ready' call
	const liveFromCall = 3
	readyCalls := make(chan struct{}, 100)
	var readyCount atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/ready", func(res http.ResponseWriter, req *http.Request) {
		count := readyCount.Add(1)
		readyCalls <- struct{}{}
		if count >= liveFromCall {
			fmt.Fprintln(res, "LIVE")
			return
		}
		res.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(res, "PRE_INITIALIZING")
	})
	mux.HandleFunc("/stats", func(res http.ResponseWriter, req *http.Request) {
		fmt.Fprintln(res, `{ "stats": [ { "name": "control_plane.connected_state", "value": 1 } ] }`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var pollData EnvoyEndpointHttpData
	pollData.client = &http.Client{Timeout: healthCheckHttpClientTimeout}
	pollData.readyReq, _ = http.NewRequest(http.MethodGet, srv.URL+"/ready", nil)
	pollData.statsReq, _ = http.NewRequest(http.MethodGet, srv.URL+"/stats", nil)
	pollData.agentStartTime = time.Now()

	var messageSources messagesources.MessageSources
	messageSources.SetupChannels()

	var healthStatus HealthStatus
	healthStatus.EnvoyReadinessState = NOT_INITIALIZED

	stop := make(chan struct{})
	done := make(chan struct{})
	start := time.Now()
	go func() {
		healthStatus.pollEnvoyHealth(&pollData, agentConfig, &messageSources, stop)
		close(done)
	}()

	// The startup phase polls every 100ms, so LIVE is reached well before the 2s steady interval.
	for i := 0; i < liveFromCall; i++ {
		select {
		case <-readyCalls:
		case <-time.After(time.Second):
			assert.FailNow(t, "startup phase did not poll Envoy at the startup interval")
		}
	}
	assert.Less(t, time.Since(start), time.Second)

	// After LIVE the loop switches to the 2s steady interval: no more polls within the next 1.5s.
	select {
	case <-readyCalls:
		assert.Fail(t, "health check kept polling at the startup interval after Envoy was LIVE")
	case <-time.After(1500 * time.Millisecond):
	}

	close(stop)
	<-done
	assert.Equal(t, "HEALTHY", healthStatus.HealthStatus)
}
