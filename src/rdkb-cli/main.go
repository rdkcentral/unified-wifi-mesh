/*
  If not stated otherwise in this file or this component's LICENSE file the
  following copyright and licenses apply:

  Copyright 2023 RDK Management

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

package main

/*
#cgo CFLAGS: -I../../inc -I../../../OneWifi/include -I../../../OneWifi/source/utils -I../../../halinterface/include
#cgo LDFLAGS: -L../../install/lib -lemcli -lcjson -lreadline
#include <stdio.h>
#include <readline/readline.h>
#include <readline/history.h>
#include "em_cli_apis.h"
*/
import "C"

import (
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
)

const remoteCtrl_Addr_path = "/nvram/remoteCtrl.json"
const dppURIFileName = "DPPURI_sendable.json"

var nonHex = regexp.MustCompile(`[^a-fA-F0-9]`)
var dppChannelListRe = regexp.MustCompile(`^[0-9]+/[0-9]+(,[0-9]+/[0-9]+)*$`)
var timerCount = 0
var dppStartMu sync.Mutex

// ===== SIMPLIFIED DATA MODELS =====

type RemoteIPConfig struct {
    IP   string `json:"ip"`
    Port string `json:"port"`
}

// classChannelMap struct to store channel capability
type classChannelMap struct {
	class       int
	channelList []int
}

type HaulConfig struct {
    HaulType     string `json:"HaulType"`
    SSID         string `json:"SSID"`
    PassPhrase   string `json:"PassPhrase"`
    Enabled      bool   `json:"Enable"`
    Bands        []string `json:"Band"`
    SecurityType string `json:"Security"`
    VlanID       int    `json:"vlanId"`
}

type HaulTypeVisual struct {
    Name        string     `json:"name"`
    SSID        string     `json:"ssid"`
    VlanId      int        `json:"VlanId"`
    BSSList     []BSS      `json:"BSSList"`
}

//structure of the incoming wifireset payload
type WifiResetPayload struct {
    HaulTypes   []HaulConfig `json:"haulTypes"`
}

type TopologyNode struct {
    Result struct {
        Device NetworkDevice `json:"device"`
    } `json:"result"`
}

type NetworkDevice struct {
    ID        string     `json:"id"`
    Name      string     `json:"-"`
    Backhaul  *Backhaul  `json:"backhaul,omitempty"`
    RadioList []Radio    `json:"radioList"`
}

type Backhaul struct {
    MACAddress string          `json:"macAddress"`
    MediaType  string          `json:"mediaType"`
    Child      []NetworkDevice `json:"child"`
}

type Radio struct {
    Band     int      `json:"band"`
    Channel  int      `json:"channel"`
    IEEE     string   `json:"IEEE"`
    BSSList  []BSS    `json:"bssList"`
}

type BSS struct {
    BSSID     string `json:"BSSID"`
    MLDAddr   string `json:"MLDAddr"`
    VapMode   int    `json:"vapMode"`
    HaulType  string `json:"haulType"`
    VlanId    int    `json:"VlanId"`
    Band      int    `json:"Band"`
    IEEE      string `json:"IEEE"`
    SSID      string `json:"ssid"`
    STAList   []STA  `json:"staList"`
}

type STA struct {
    MACAddress  string `json:"MACAddress"`
    MLDAddr     string `json:"MLDAddr"`
    ClientType  string `json:"clientType"`
    Associated  bool   `json:"Associated"`
    SSID        string `json:"-"`
}

type clientAssocCtrlRequest struct {
    Bssid          string   `json:"Bssid"`
    AssocControl   int      `json:"AssocControl"`
    ValidityPeriod int      `json:"ValidityPeriod"`
    StaMacList     []string `json:"StaMacList"`
}

// startDppRequest is the POST /start_dpp body.
// The controller parses a single string field, URI, of the form
// DPP:<tag>:<value>;...;;
// Provide that string in URI, or the individual tags and this handler
// assembles it. Tags the controller reads:
//   V  DPP version, integer >= 2 (required)
//   M  enrollee MAC, 12 hex digits, no separators (required, non-zero)
//   C  channel list, opclass/channel pairs such as 81/1,115/36 (optional)
//   K  enrollee bootstrap public key, base64 DER (required)
//   I, H, B are accepted in the URI and ignored by the controller
// Country code is not in this payload. The controller converts C using the
// first device country code, or "US" when that is empty.
type startDppRequest struct {
    URI string `json:"URI"`
    V   *int   `json:"V"`
    M   string `json:"M"`
    C   string `json:"C"`
    K   string `json:"K"`
    I   string `json:"I"`
    H   string `json:"H"`
    B   string `json:"B"`
}

type Device struct {
	MAC             string         `json:"mac"`
	Role            string         `json:"role"`
	Vendor          string         `json:"vendor"`
	Model           string         `json:"model"`
	IPAddress       string         `json:"ip_address"`
	Status          string         `json:"status"`
	LastSeen        time.Time      `json:"last_seen"`
	Uptime          string         `json:"uptime"`
	Capabilities    Capability     `json:"capabilities"`
	Metrics         DeviceMetrics  `json:"metrics"`
	SecurityProfile SecurityProfile `json:"security_profile"`
	Location        Location       `json:"location"`
}

type Capability struct {
	WiFi7Support   bool     `json:"wifi7_support"`
	MaxMeshLinks   int      `json:"max_mesh_links"`
	Firmware       string   `json:"firmware"`
	SerialNumber   string   `json:"serial_number"`
	SupportedBands []string `json:"supported_bands"`
}

type DeviceMetrics struct {
	CPUUsage         float64   `json:"cpu_usage_percent"`
	MemoryUsage      float64   `json:"memory_usage_percent"`
	Temperature      float64   `json:"temperature_celsius"`
	PowerConsumption float64   `json:"power_consumption_watts"`
        TxBytes          uint64    `json:"tx_bytes"`
        RxBytes          uint64    `json:"rx_bytes"`
        TxRate           float64   `json:"tx_rate_mbps"`
        RxRate           float64   `json:"rx_rate_mbps"`
        TxPackets        uint64    `json:"tx_packets"`
        RxPackets        uint64    `json:"rx_packets"`
        ErrorRate        float64   `json:"error_rate_percent"`
        Uptime           int64     `json:"uptime_seconds"`
        ActiveClients    int       `json:"active_clients"`
        ChannelUtil24    float64   `json:"channel_util_2_4ghz_percent"`
        ChannelUtil5     float64   `json:"channel_util_5ghz_percent"`
	LastUpdated      time.Time `json:"last_updated"`
}

type Client struct {
	MAC            string        `json:"mac"`
	Hostname       string        `json:"hostname"`
	IPAddress      string        `json:"ip_address"`
	ConnectedAP    string        `json:"connected_ap_mac"`
	ConnectedBSSID string        `json:"connected_bssid"`
	ConnectionTime time.Time     `json:"connection_time"`
	DeviceType     string        `json:"device_type"`
	Manufacturer   string        `json:"manufacturer"`
	LastActivity   time.Time     `json:"last_activity"`
	ClientMetrics  ClientMetrics `json:"client_metrics"`
	Location       ClientLocation `json:"location"`
}

type ClientMetrics struct {
        RSSI        int       `json:"rssi_dbm"`
        SNR         int       `json:"snr_db"`
        TxRate      int       `json:"tx_rate_mbps"`
        RxRate      int       `json:"rx_rate_mbps"`
        Latency     float64   `json:"latency_ms"`
        DataUsage   uint64    `json:"data_usage_bytes"`
        LastUpdated time.Time `json:"last_updated"`
        PacketLoss  float64   `json:"packet_loss_percent"`
        Retries     int       `json:"retries"`
        LinkQuality int       `json:"link_quality_percent"`
}

// ===== PERFORMANCE TRACKING STRUCTURES =====
        
type DevicePerformanceHistory struct { 
        DeviceMAC      string                   `json:"device_mac"`
        DeviceName     string                   `json:"device_name"`
        Clients        []ClientPerformanceData  `json:"clients"`
        Metrics        []TimeSeriesMetric       `json:"metrics"`
        Alarms         []PerformanceAlarm       `json:"alarms"`
        LastUpdated    time.Time                `json:"last_updated"`
}

type ClientPerformanceData struct {
        MAC              string                `json:"mac"`
        Hostname         string                `json:"hostname"`
        DeviceType       string                `json:"device_type"`
        CurrentMetrics   ClientLinkMetrics     `json:"current_metrics"`
        History          []TimeSeriesMetric    `json:"history"`
        Alarms           []ClientAlarm         `json:"alarms"`
        ConnectionHealth string                `json:"connection_health"`
        LastUpdated      time.Time             `json:"last_updated"`
}       
type ClientLinkMetrics struct {
        RSSI          int       `json:"rssi_dbm"`
        SNR           int       `json:"snr_db"`
        TxRate        int       `json:"tx_rate_mbps"`
        RxRate        int       `json:"rx_rate_mbps"`
        Latency       float64   `json:"latency_ms"`
        PacketLoss    float64   `json:"packet_loss_percent"`
        Retries       int       `json:"retries"`
        LinkQuality   int       `json:"link_quality_percent"`
        DataRate      float64   `json:"data_rate_mbps"`
        SignalQuality string    `json:"signal_quality"`
        Timestamp     time.Time `json:"timestamp"`
}

type TimeSeriesMetric struct {
        Timestamp time.Time              `json:"timestamp"`
        Values    map[string]interface{} `json:"values"`
}

type PerformanceAlarm struct {
        ID          string    `json:"id"`
        Severity    string    `json:"severity"`
        Type        string    `json:"type"`
        Message     string    `json:"message"`
        Value       float64   `json:"value"`
        Threshold   float64   `json:"threshold"`
        Timestamp   time.Time `json:"timestamp"`
        Acknowledged bool     `json:"acknowledged"`
}

type ClientAlarm struct {
        ID          string    `json:"id"`
        ClientMAC   string    `json:"client_mac"`
        Severity    string    `json:"severity"`
        Type        string    `json:"type"`
        Message     string    `json:"message"`
        Value       float64   `json:"value"`
        Threshold   float64   `json:"threshold"`
        Timestamp   time.Time `json:"timestamp"`
        Acknowledged bool     `json:"acknowledged"`
}
type Location struct {
	Building    string  `json:"building"`
	Floor       string  `json:"floor"`
	Room        string  `json:"room"`
	Description string  `json:"description"`
	Position3D  Point3D `json:"position_3d"`
}

type Point3D struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
	Z float64 `json:"z"`
}

type ClientLocation struct {
	EstimatedPosition Point3D   `json:"estimated_position"`
	ConnectedAP       string    `json:"connected_ap"`
	LastUpdate        time.Time `json:"last_update"`
	Accuracy          float64   `json:"accuracy_meters"`
}

type SecurityProfile struct {
	ProfileName    string `json:"profile_name"`
	AuthMethod     string `json:"auth_method"`
	EncryptionType string `json:"encryption_type"`
	SecurityLevel  string `json:"security_level"`
}

type MeshTopology struct {
	MeshID        string             `json:"mesh_id"`
	ControllerMAC string             `json:"controller_mac"`
	Nodes         int                `json:"nodes"`
	Protocol      string             `json:"protocol"`
	Version       string             `json:"version"`
	Performance   PerformanceMetrics `json:"performance"`
	LastUpdated   time.Time          `json:"last_updated"`
}

type PerformanceMetrics struct {
	AverageThroughput float64 `json:"average_throughput_mbps"`
	AverageLatency    float64 `json:"average_latency_ms"`
	TotalClients      int     `json:"total_clients"`
}

type SystemConfig struct {
	ControllerSettings ControllerSettings `json:"controller_settings"`
	SecuritySettings   SecuritySettings   `json:"security_settings"`
}

type ControllerSettings struct {
	AutoOptimization   bool `json:"auto_optimization"`
	ChannelPlanning    bool `json:"channel_planning"`
	PowerManagement    bool `json:"power_management"`
	FirmwareManagement bool `json:"firmware_management"`
}

type SecuritySettings struct {
	IntrusionDetection bool     `json:"intrusion_detection"`
	AccessControl      bool     `json:"access_control"`
	ThreatProtection   bool     `json:"threat_protection"`
	AllowedMACs        []string `json:"allowed_macs"`
	BlockedMACs        []string `json:"blocked_macs"`
}
//ckp start
type WirelessProfile struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	SSID              string            `json:"ssid"`
	SecurityType      string            `json:"security_type"`
	Passphrase        string            `json:"passphrase,omitempty"`
	VlanID            int               `json:"vlan_id"`
	Hidden            bool              `json:"hidden"`
	GuestNetwork      bool              `json:"guest_network"`
	Enabled           bool              `json:"enabled"`
	BandwidthLimitMbps int              `json:"bandwidth_limit_mbps,omitempty"`
	Bands             []string          `json:"bands"`
	CaptivePortal     *CaptivePortal    `json:"captive_portal,omitempty"`
	TimeRestriction   *TimeRestriction  `json:"time_restriction,omitempty"`
	DeviceIsolation   bool              `json:"device_isolation"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

type CaptivePortal struct {
	Enabled           bool   `json:"enabled"`
	SplashPage        string `json:"splash_page"`
	TermsAcceptance   bool   `json:"terms_acceptance"`
	SessionTimeoutMin int    `json:"session_timeout_minutes"`
}

type TimeRestriction struct {
	Enabled      bool     `json:"enabled"`
	AllowedHours string   `json:"allowed_hours"`
	AllowedDays  []string `json:"allowed_days"`
}

type RadioConfig struct {
	Band            string            `json:"band"`
	Enabled         bool              `json:"enabled"`
	AutoChannel     bool              `json:"auto_channel"`
	Channel         int               `json:"channel"`
	ChannelWidth    int               `json:"channel_width"`
	TxPowerAuto     bool              `json:"tx_power_auto"`
	TxPowerDbm      int               `json:"tx_power_dbm"`
	CountryCode     string            `json:"country_code"`
	BeaconInterval  int               `json:"beacon_interval_ms"`
	DTIMPeriod      int               `json:"dtim_period"`
	RTSThreshold    int               `json:"rts_threshold"`
	FragThreshold   int               `json:"fragmentation_threshold"`
	DFSEnabled      bool              `json:"dfs_enabled,omitempty"`
	PSCOnly         bool              `json:"psc_only,omitempty"`
	WiFi7Features   *WiFi7Features    `json:"wifi7_features,omitempty"`
	DeviceList      []WifiChannelConfig      `json:"device_list"`
}

type WifiChannelConfig struct {
    DeviceID       string           `json:"device_id"`
    SupportedClass []ClassInfo      `json:"supported_class"`
    SelectedConfig []channelConfig  `json:"selected_config,omitempty"`
}

type WiFi7Features struct {
	MLOEnabled          bool `json:"mlo_enabled"`
	MultiRUEnabled      bool `json:"multi_ru_enabled"`
	PuncturedPreamble   bool `json:"punctured_preamble"`
	Support320MHz       bool `json:"support_320mhz"`
}

type ChannelInfo struct {
	Channel     int    `json:"channel"`
	Frequency   int    `json:"frequency_mhz"`
	DFSRequired bool   `json:"dfs_required"`
	MaxTxPower  int    `json:"max_tx_power_dbm"`
	Availability string `json:"availability"`
	Utilization  float64 `json:"utilization,omitempty"`
	NoiseFloor   int    `json:"noise_floor_dbm,omitempty"`
}

type ClassInfo struct {
	Class      int      `json:"class"`
	Channel    []int    `json:"supported_channels"`
}

// channelConfig struct to store previous configuration
type channelConfig struct {
	DeviceID    string `json:"device_id,omitempty"`
	RadioID    string  `json:"radio_id"`
	RadioIndex int     `json:"radio_index"`
	Class      int     `json:"class"`
	Channels   []int   `json:"channels"`
	Preferences []int  `json:"preferences"`
}

type AdvancedWirelessSettings struct {
	BandSteering     *BandSteeringConfig `json:"band_steering"`
	LoadBalancing    *LoadBalancingConfig `json:"load_balancing"`
	AirtimeFairness  bool                `json:"airtime_fairness"`
	FastTransition   bool                `json:"fast_transition"`
	OFDMA            bool                `json:"ofdma"`
	MUMIMO           bool                `json:"mu_mimo"`
	Beamforming      bool                `json:"beamforming"`
	TWT              bool                `json:"twt"`
	SpatialReuse     bool                `json:"spatial_reuse"`
	UpdatedAt        time.Time           `json:"updated_at"`
}

type BandSteeringConfig struct {
	Enabled               bool    `json:"enabled"`
	Policy                string  `json:"policy"` // conservative, balanced, aggressive
	RSSIThreshold2G4      int     `json:"rssi_threshold_2g4"`
	RSSIThreshold5G       int     `json:"rssi_threshold_5g"`
	RSSIThreshold6G       int     `json:"rssi_threshold_6g"`
	UtilizationThreshold  float64 `json:"utilization_threshold_percent"`
	BlockTimeSeconds      int     `json:"block_time_seconds"`
	ProbeResponseSuppress bool    `json:"probe_response_suppression"`
}

type LoadBalancingConfig struct {
	Enabled                   bool    `json:"enabled"`
	Algorithm                 string  `json:"algorithm"` // client_count, airtime_fairness, rssi_load_balanced
	RebalanceIntervalSeconds  int     `json:"rebalance_interval_seconds"`
	ClientCountThreshold      int     `json:"client_count_threshold"`
	UtilizationThreshold      float64 `json:"utilization_threshold_percent"`
	RSSIDifferenceThreshold   int     `json:"rssi_difference_threshold"`
}
type ChannelScanRequest struct {
	ScanDuration  int      `json:"scan_duration"` // seconds
	Bands         []string `json:"bands,omitempty"`
	PassiveScan   bool     `json:"passive_scan"`
}

type ChannelScanResults struct {
	ScanTime    time.Time                        `json:"scan_time"`
	Duration    int                              `json:"duration_seconds"`
	Results     map[string]*BandScanResults      `json:"results"` // band -> results
	Recommendations map[string]*ChannelRecommendation `json:"recommendations"`
}

type BandScanResults struct {
	Band         string        `json:"band"`
	Channels     []ChannelInfo `json:"channels"`
	Interference float64       `json:"interference_level"`
	NoiseFloor   int           `json:"average_noise_floor"`
}

type ChannelRecommendation struct {
	RecommendedChannel int     `json:"recommended_channel"`
	Reason            string  `json:"reason"`
	ExpectedImprovement float64 `json:"expected_improvement_percent"`
}

type APMetricReporting struct {
	Interval            int       `json:"interval"`
	ManagedClientMarker string    `json:"managedClientMarker"`
}

type Default802_1Q_Settings struct {
	PrimaryVLANID   int     `json:"primaryVLANID"`
	DefaultPCP      int     `json:"defaultPCP"`
}

type UnsuccessfulAssociation struct {
	ReportUnsuccessAssoc bool `json:"reportUnsuccessAssoc"`
	MaxReportingRate  int  `json:"maxReportingRate"`
}

type BackhaulBSSConfig struct {
    BSSID                  string `json:"bssid"`
    Profile1bSTADisallowed bool   `json:"profile1bSTADisallowed"`
    Profile2bSTADisallowed bool   `json:"profile2bSTADisallowed"`
}

type QoSManagementPolicy struct {
    MSCSDisallowedSTAList []string `json:"mscsDisallowedSTAList"`
    SCSDisallowedSTAList  []string `json:"scsDisallowedSTAList"`
}

type RadioSpecificMetrics struct {
	ID                      string   `json:"id"`
	STARCPIThreshold        int      `json:"starCPIThreshold"`
	STARCPIHysteresis       int      `json:"starCPIHysteresis"`
	APUtilizationThreshold  int      `json:"apUtilizationThreshold"`
	STATrafficStats         int      `json:"staTrafficStats"`
	STALinkMetrics          int      `json:"staLinkMetrics"`
	STAStatus               int      `json:"staStatus"`
}

type RadioSteeringParameters struct  {
	ID                    string   `json:"id"`
    SteeringPolicy        int      `json:"steeringPolicy"`
    UtilizationThreshold  int      `json:"utilizationThreshold"`
    RCPIThreshold         int      `json:"rcpiThreshold"`
}

type wifiPolicyConfig struct {
	ID                             string                  `json:"id"`
	MediaType                      string                  `json:"mediaType"`
	APMetricReportingPolicy        APMetricReporting       `json:"apMetricReportingPolicy,omitempty"`
	LocalSteeringDisallowed        []string                `json:"localSteeringDisallowed"`
	BTMSteeringDisallowed          []string                `json:"btmSteeringDisallowed"`
	ReportIndependentChannelScans  int                     `json:"reportIndependentChannelScans"`
	Default802_1Q_SettingsPolicy   Default802_1Q_Settings  `json:"default802_1Q_SettingsPolicy"`
	UnsuccessfulAssocPolicy        UnsuccessfulAssociation   `json:"unsuccessfulAssocPolicy"`
	BackhaulBSSConfigPolicy        []BackhaulBSSConfig       `json:"backhaulBssConfigPolicy,omitempty"`
	QoSManagementPolicy            QoSManagementPolicy       `json:"qosManagementPolicy,omitempty"`
	RadioSpecificMetricsPolicy     []RadioSpecificMetrics    `json:"radioSpecificMetricsPolicy,omitempty"`
	RadioSteeringParametersPolicy  []RadioSteeringParameters `json:"radioSteeringParametersPolicy,omitempty"`
}


//ckp end
//ckp cov start
// ===== COVERAGE MAP DATA STRUCTURES =====

type CoverageAnalysis struct {
	TotalCoverage     float64              `json:"total_coverage"`
	ExcellentCoverage float64              `json:"excellent_coverage"`
	GoodCoverage      float64              `json:"good_coverage"`
	FairCoverage      float64              `json:"fair_coverage"`
	PoorCoverage      float64              `json:"poor_coverage"`
	WeakAreas         float64              `json:"weak_areas"`
	DeadZones         float64              `json:"dead_zones"`
	InterferenceLevel string               `json:"interference_level"`
	WeakZones         []WeakZone           `json:"weak_zones"`
	PlacementSuggestions []PlacementSuggestion `json:"placement_suggestions"`
	CoverageMap       [][]SignalPoint      `json:"coverage_map,omitempty"`
	AnalyzedAt        time.Time            `json:"analyzed_at"`
}

type WeakZone struct {
	ID          string    `json:"id"`
	Points      string    `json:"points"` // SVG polygon points
	Area        float64   `json:"area_m2"`
	AverageRSSI int       `json:"average_rssi"`
	Severity    string    `json:"severity"` // low, medium, high, critical
	Reason      string    `json:"reason"`
	Center      Point2D   `json:"center"`
}

type PlacementSuggestion struct {
	ID                  string    `json:"id"`
	X                   float64   `json:"x"`
	Y                   float64   `json:"y"`
	Z                   float64   `json:"z,omitempty"`
	DeviceType          string    `json:"device_type"` // controller, agent, extender
	PredictedRadius     float64   `json:"predicted_radius_m"`
	PredictedQuality    string    `json:"predicted_quality"`
	InterferenceRisk    string    `json:"interference_risk"`
	CoverageImprovement float64   `json:"coverage_improvement_percent"`
	Priority            int       `json:"priority"` // 1-10, higher is better
	Reason              string    `json:"reason"`
	EstimatedCost       float64   `json:"estimated_cost,omitempty"`
}

type SignalPoint struct {
	X         float64 `json:"x"`
	Y         float64 `json:"y"`
	RSSI      int     `json:"rssi"`
	SNR       int     `json:"snr,omitempty"`
	Quality   string  `json:"quality"` // excellent, good, fair, poor, none
	Sources   []string `json:"sources,omitempty"` // Contributing device MACs
	Interference float64 `json:"interference,omitempty"`
}

type Point2D struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

type CoverageRequest struct {
	Band            string  `json:"band"`             // 2.4ghz, 5ghz, 6ghz
	Threshold       int     `json:"threshold"`        // Minimum RSSI in dBm
	MapScale        float64 `json:"map_scale"`        // Meters per pixel
	Resolution      int     `json:"resolution,omitempty"` // Analysis grid resolution
	IncludeHeatmap  bool    `json:"include_heatmap,omitempty"`
	FloorPlanID     string  `json:"floor_plan_id,omitempty"`
}

type OptimizationRequest struct {
	Band            string  `json:"band"`
	CoverageTarget  float64 `json:"coverage_target"`  // Desired coverage percentage
	SignalThreshold int     `json:"signal_threshold"` // Minimum acceptable RSSI
	MaxDevices      int     `json:"max_devices,omitempty"` // Budget constraint
	Budget          float64 `json:"budget,omitempty"`      // Cost constraint
	Priorities      []string `json:"priorities,omitempty"` // coverage, cost, performance
}

type FloorPlan struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Width       int       `json:"width_pixels"`
	Height      int       `json:"height_pixels"`
	Scale       float64   `json:"scale_meters_per_pixel"`
	Obstacles   []Obstacle `json:"obstacles,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Obstacle struct {
	Type        string    `json:"type"` // wall, door, window, furniture
	Points      []Point2D `json:"points"`
	Attenuation float64   `json:"attenuation_db"` // Signal loss in dB
	Material    string    `json:"material,omitempty"`
}

// Holds parameters for Unassociated STA Link Metrics Query
type unassocStaChannel struct {
        Channel     int      `json:"channel"`
        StaMacList  []string `json:"sta_macs"`
}

type unassocStaOpClass struct {
        OpClass int                  `json:"opclass"`
        Channels []unassocStaChannel `json:"channels"`
}

type unassocStaQueryRequest struct {
        AlMac string                  `json:"AlMac"`
        QueryList []unassocStaOpClass `json:"UnassocStaQueryList"`
}

//ckp cov end
// ===== GLOBAL VARIABLES =====
var (
	devices      []Device
	clients      []Client
	meshTopology MeshTopology
	systemConfig SystemConfig

	upgrader = websocket.Upgrader{
		// Allow all origins for demo; tighten for prod
		CheckOrigin: func(r *http.Request) bool { return true },
	}

	wsConnections []*websocket.Conn
	wsMu          sync.Mutex
        wirelessProfiles []WirelessProfile
	radioConfigs     map[string]*RadioConfig
	advancedSettings *AdvancedWirelessSettings
	lastScanResults  *ChannelScanResults
	wirelessMutex    sync.RWMutex
        currentCoverage  *CoverageAnalysis
	floorPlans       map[string]*FloorPlan
	coverageMutex    sync.RWMutex
	analysisCache    map[string]*CoverageAnalysis // Cache for different analysis parameters
	cacheExpiration  = 5 * time.Minute
        
          // Performance tracking
        performanceHistory map[string]*DevicePerformanceHistory
        performanceMutex   sync.RWMutex
        metricsHistory     []TimeSeriesMetric
        maxHistoryPoints   = 100    
)

// ===== INITIALIZATION =====

func init() {
	loadDevices()
	loadClients()
	generateMeshTopology()
	loadSystemConfig()
        initWirelessSettings()
        initCoverageMap()
        initDefaultFloorPlans()
        initPerformanceTracking()
}


func initCoverageMap() {
	floorPlans = make(map[string]*FloorPlan)
	analysisCache = make(map[string]*CoverageAnalysis)
	
	// Initialize default floor plans
	initDefaultFloorPlans()
	
	// Run initial coverage analysis
	go func() {
		time.Sleep(2 * time.Second) // Wait for devices to load
		analyzeCurrentCoverage()
	}()
	
	log.Printf("Coverage map initialized")
}

func initDefaultFloorPlans() {
	defaultPlan := &FloorPlan{
		ID:        "1st-floor",
		Name:      "1st Floor",
		URL:       "/nvram/static/floorplans/1st-floor.jpg",
		Width:     1000,
		Height:    600,
		Scale:     0.1, // 10cm per pixel
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	
	floorPlans["1st-floor"] = defaultPlan
	floorPlans["default"] = defaultPlan
}

// ===== COVERAGE ANALYSIS HANDLERS =====

func getCoverageAnalysisHandler(w http.ResponseWriter, r *http.Request) {
	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	if currentCoverage == nil {
		// Run analysis if not available
		go analyzeCurrentCoverage()
		
		// Return basic response
		response := &CoverageAnalysis{
			TotalCoverage:     85.0,
			ExcellentCoverage: 60.0,
			WeakAreas:        15.5,
			DeadZones:        5.2,
			InterferenceLevel: "Low",
			WeakZones:        []WeakZone{},
			PlacementSuggestions: []PlacementSuggestion{},
			AnalyzedAt:       time.Now(),
		}
		
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(response)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(currentCoverage)
}

func analyzeCoverageHandler(w http.ResponseWriter, r *http.Request) {
	var request CoverageRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Validate request
	if request.Band == "" {
		request.Band = "2.4ghz"
	}
	if request.Threshold == 0 {
		request.Threshold = -70
	}
	if request.MapScale == 0 {
		request.MapScale = 0.1
	}

	// Check cache
	cacheKey := fmt.Sprintf("%s_%d_%.3f", request.Band, request.Threshold, request.MapScale)
	coverageMutex.RLock()
	if cached, exists := analysisCache[cacheKey]; exists {
		if time.Since(cached.AnalyzedAt) < cacheExpiration {
			coverageMutex.RUnlock()
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(cached)
			return
		}
	}
	coverageMutex.RUnlock()

	// Run analysis
	analysis, err := performCoverageAnalysis(request)
	if err != nil {
		http.Error(w, fmt.Sprintf("Analysis failed: %v", err), http.StatusInternalServerError)
		return
	}

	// Cache result
	coverageMutex.Lock()
	analysisCache[cacheKey] = analysis
	if currentCoverage == nil || request.Band == "2.4ghz" {
		currentCoverage = analysis
	}
	coverageMutex.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(analysis)
}

func optimizePlacementHandler(w http.ResponseWriter, r *http.Request) {
	var request OptimizationRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Validate request
	if request.Band == "" {
		request.Band = "2.4ghz"
	}
	if request.CoverageTarget == 0 {
		request.CoverageTarget = 95.0
	}
	if request.SignalThreshold == 0 {
		request.SignalThreshold = -70
	}

	// Run optimization
	suggestions, err := optimizeDevicePlacement(request)
	if err != nil {
		http.Error(w, fmt.Sprintf("Optimization failed: %v", err), http.StatusInternalServerError)
		return
	}

	response := map[string]interface{}{
		"success":     true,
		"suggestions": suggestions,
		"parameters":  request,
		"timestamp":   time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}
// ===== FLOOR PLAN HANDLERS =====

func getFloorPlansHandler(w http.ResponseWriter, r *http.Request) {
	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	response := map[string]interface{}{
		"floor_plans": floorPlans,
		"total":       len(floorPlans),
		"timestamp":   time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func uploadFloorPlanHandler(w http.ResponseWriter, r *http.Request) {
	var floorPlan FloorPlan
	if err := json.NewDecoder(r.Body).Decode(&floorPlan); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Validate floor plan
	if floorPlan.Name == "" {
		http.Error(w, "Floor plan name is required", http.StatusBadRequest)
		return
	}

	coverageMutex.Lock()
	defer coverageMutex.Unlock()

	// Generate unique ID if not provided
	if floorPlan.ID == "" {
		floorPlan.ID = fmt.Sprintf("floorplan_%d", time.Now().UnixNano())
	}

	floorPlan.CreatedAt = time.Now()
	floorPlan.UpdatedAt = time.Now()

	floorPlans[floorPlan.ID] = &floorPlan

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Floor plan uploaded successfully",
		"plan":    floorPlan,
	})
}

func getFloorPlanHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	floorPlan, exists := floorPlans[id]
	if !exists {
		http.Error(w, "Floor plan not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(floorPlan)
}

func updateFloorPlanHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	var updatedPlan FloorPlan
	if err := json.NewDecoder(r.Body).Decode(&updatedPlan); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	coverageMutex.Lock()
	defer coverageMutex.Unlock()

	existingPlan, exists := floorPlans[id]
	if !exists {
		http.Error(w, "Floor plan not found", http.StatusNotFound)
		return
	}

	// Preserve creation time and ID
	updatedPlan.ID = id
	updatedPlan.CreatedAt = existingPlan.CreatedAt
	updatedPlan.UpdatedAt = time.Now()

	floorPlans[id] = &updatedPlan

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Floor plan updated successfully",
		"plan":    updatedPlan,
	})
}

func deleteFloorPlanHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	id := vars["id"]

	coverageMutex.Lock()
	defer coverageMutex.Unlock()

	_, exists := floorPlans[id]
	if !exists {
		http.Error(w, "Floor plan not found", http.StatusNotFound)
		return
	}

	delete(floorPlans, id)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Floor plan deleted successfully",
	})
}

// ===== COVERAGE HEATMAP HANDLERS =====

func getCoverageHeatmapHandler(w http.ResponseWriter, r *http.Request) {
	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	if currentCoverage == nil {
		// Run analysis if not available
		go analyzeCurrentCoverage()
		
		http.Error(w, "Coverage analysis in progress", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"heatmap":   currentCoverage.CoverageMap,
		"timestamp": currentCoverage.AnalyzedAt,
	})
}

func getBandHeatmapHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	band := vars["band"]

	// Default to 2.4GHz if no band specified
	if band == "" {
		band = "2.4ghz"
	}

	// Perform band-specific coverage analysis
	request := CoverageRequest{
		Band:           band,
		Threshold:      -70,
		MapScale:       0.1,
		IncludeHeatmap: true,
	}

	analysis, err := performCoverageAnalysis(request)
	if err != nil {
		http.Error(w, fmt.Sprintf("Analysis failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"band":      band,
		"heatmap":   analysis.CoverageMap,
		"timestamp": analysis.AnalyzedAt,
	})
}

// ===== ADDITIONAL SIMULATION AND PLACEMENT HANDLERS =====

func simulateDevicePlacementHandler(w http.ResponseWriter, r *http.Request) {
	var placementRequest struct {
		Devices []Point3D `json:"devices"`
		Band    string    `json:"band"`
	}

	if err := json.NewDecoder(r.Body).Decode(&placementRequest); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	if placementRequest.Band == "" {
		placementRequest.Band = "2.4ghz"
	}

	// Simulate coverage with proposed device placements
	coverage, err := simulateCoverageWithPlacement(placementRequest.Devices, placementRequest.Band)
	if err != nil {
		http.Error(w, fmt.Sprintf("Simulation failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"coverage":   coverage,
		"devices":    placementRequest.Devices,
		"timestamp":  time.Now(),
	})
}

func predictPlacementHandler(w http.ResponseWriter, r *http.Request) {
	var request OptimizationRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	// Default values if not provided
	if request.Band == "" {
		request.Band = "2.4ghz"
	}
	if request.CoverageTarget == 0 {
		request.CoverageTarget = 95.0
	}
	if request.SignalThreshold == 0 {
		request.SignalThreshold = -70
	}

	suggestions, err := optimizeDevicePlacement(request)
	if err != nil {
		http.Error(w, fmt.Sprintf("Placement prediction failed: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"suggestions": suggestions,
		"request":     request,
		"timestamp":   time.Now(),
	})
}

// Simulation function (you'll want to implement a full simulation logic)
// In the simulateCoverageWithPlacement function, modify the function signature and implementation:
func simulateCoverageWithPlacement(devicePositions []Point3D, band string) (*CoverageAnalysis, error) {
    // Create temporary devices from positions
    var simulatedDevices []Device
    for _, pos := range devicePositions {
        simulatedDevice := Device{
            MAC:      fmt.Sprintf("SIM:%f:%f:%f", pos.X, pos.Y, pos.Z),
            Status:   "Online",
            Location: Location{Position3D: pos},
        }
        simulatedDevices = append(simulatedDevices, simulatedDevice)
    }

    // Temporarily replace global devices
    originalDevices := devices
    devices = append(originalDevices, simulatedDevices...)
    defer func() { devices = originalDevices }()

    request := CoverageRequest{
        Band:           band,
        Threshold:      -70,
        MapScale:       0.1,
        IncludeHeatmap: true,
    }

    return performCoverageAnalysis(request)
}
// Weak zone and dead spot handlers
func getWeakZonesHandler(w http.ResponseWriter, r *http.Request) {
	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	if currentCoverage == nil {
		http.Error(w, "No coverage analysis available", http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"weak_zones": currentCoverage.WeakZones,
		"timestamp":  currentCoverage.AnalyzedAt,
	})
}

func getDeadSpotsHandler(w http.ResponseWriter, r *http.Request) {
	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	if currentCoverage == nil {
		http.Error(w, "No coverage analysis available", http.StatusServiceUnavailable)
		return
	}

	deadSpots := []WeakZone{}
	for _, zone := range currentCoverage.WeakZones {
		if zone.Severity == "critical" {
			deadSpots = append(deadSpots, zone)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"dead_spots": deadSpots,
		"timestamp":  currentCoverage.AnalyzedAt,
	})
}

// Reporting handlers
func generateCoverageReportHandler(w http.ResponseWriter, r *http.Request) {
	coverageMutex.RLock()
	defer coverageMutex.RUnlock()

	if currentCoverage == nil {
		http.Error(w, "No coverage analysis available", http.StatusServiceUnavailable)
		return
	}

	report := map[string]interface{}{
		"total_coverage":     currentCoverage.TotalCoverage,
		"excellent_coverage": currentCoverage.ExcellentCoverage,
		"weak_zones":         currentCoverage.WeakZones,
		"placement_suggestions": currentCoverage.PlacementSuggestions,
		"timestamp":          currentCoverage.AnalyzedAt,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(report)
}

func generateCoverageReportPDFHandler(w http.ResponseWriter, r *http.Request) {
	// This would typically use a PDF generation library
	// For this example, we'll return a placeholder
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", "attachment; filename=coverage_report.pdf")
	
	// In a real implementation, you'd generate a PDF
	w.Write([]byte("PDF Generation Placeholder"))
}

// ===== COVERAGE CALCULATION FUNCTIONS =====

func performCoverageAnalysis(request CoverageRequest) (*CoverageAnalysis, error) {
	log.Printf("Performing coverage analysis for band %s with threshold %d dBm", request.Band, request.Threshold)

	analysis := &CoverageAnalysis{
		WeakZones:            []WeakZone{},
		PlacementSuggestions: []PlacementSuggestion{},
		AnalyzedAt:          time.Now(),
	}

	// Get online devices
	onlineDevices := getOnlineDevices()
	if len(onlineDevices) == 0 {
		return analysis, fmt.Errorf("no online devices found")
	}

	// Create signal coverage grid
	gridSize := 50 // 50x50 grid for analysis
	if request.Resolution > 0 {
		gridSize = request.Resolution
	}

	signalGrid := make([][]SignalPoint, gridSize)
	for i := range signalGrid {
		signalGrid[i] = make([]SignalPoint, gridSize)
	}

	// Calculate coverage for each grid point
	mapWidth := 1000.0  // pixels
	mapHeight := 600.0  // pixels
	
	for x := 0; x < gridSize; x++ {
		for y := 0; y < gridSize; y++ {
			pixelX := (float64(x) / float64(gridSize-1)) * mapWidth
			pixelY := (float64(y) / float64(gridSize-1)) * mapHeight
			
			signalPoint := calculateSignalAtPoint(pixelX, pixelY, onlineDevices, request.Band, request.MapScale)
			signalGrid[x][y] = signalPoint
		}
	}

	// Analyze coverage statistics
	analysis = calculateCoverageStatistics(signalGrid, request.Threshold)
	analysis.WeakZones = identifyWeakZones(signalGrid, request.Threshold, request.MapScale)
	
	// Include heatmap data if requested
	if request.IncludeHeatmap {
		analysis.CoverageMap = signalGrid
	}

	return analysis, nil
}

func calculateSignalAtPoint(x, y float64, devices []Device, band string, mapScale float64) SignalPoint {
	point := SignalPoint{
		X:       x,
		Y:       y,
		RSSI:    -100, // Start with very weak signal
		Sources: []string{},
	}

	maxRSSI := -100
	var contributingSources []string

	for _, device := range devices {
		if device.Status != "Online" {
			continue
		}

		// Get device position
		devicePos := getDeviceMapPosition(device)
		
		// Calculate distance
		distance := calculateEuclideanDistance(x, y, devicePos.X, devicePos.Y) * mapScale
		if distance < 0.1 { // Minimum distance 10cm
			distance = 0.1
		}

		// Calculate RSSI using simplified path loss model
		rssi := calculatePathLoss(device, distance, band)
		
		if rssi > maxRSSI {
			maxRSSI = rssi
			contributingSources = append(contributingSources, device.MAC)
		}

		// Add interference from multiple sources
		if rssi > -90 {
			contributingSources = append(contributingSources, device.MAC)
		}
	}

	point.RSSI = maxRSSI
	point.Sources = contributingSources
	point.Quality = classifySignalQuality(maxRSSI)
	
	// Calculate SNR (simplified)
	noiseFloor := -95
	if band == "5ghz" {
		noiseFloor = -98
	} else if band == "6ghz" {
		noiseFloor = -100
	}
	point.SNR = maxRSSI - noiseFloor

	return point
}

func calculatePathLoss(device Device, distanceM float64, band string) int {
	// Get transmit power
	txPower := 20.0 // Default 20 dBm
	if device.Metrics.PowerConsumption > 0 {
		// Estimate based on power consumption (simplified)
		if band == "2.4ghz" {
			txPower = 20.0
		} else if band == "5ghz" {
			txPower = 24.0
		} else if band == "6ghz" {
			txPower = 30.0
		}
	}

	// Get frequency
	frequency := getBandFrequencyMHz(band)
	
	// Free Space Path Loss: FSPL = 20*log10(d) + 20*log10(f) + 32.45
	// where d is distance in km, f is frequency in MHz
	distanceKm := distanceM / 1000.0
	if distanceKm < 0.001 {
		distanceKm = 0.001 // Minimum 1 meter
	}

	fspl := 20*math.Log10(distanceKm) + 20*math.Log10(frequency) + 32.45
	
	// Add environmental factors
	environmentalLoss := calculateEnvironmentalLoss(distanceM, band)
	
	// Calculate received signal strength
	rssi := txPower - fspl - environmentalLoss
	
	return int(math.Max(-100, math.Min(0, rssi)))
}

func getBandFrequencyMHz(band string) float64 {
	frequencies := map[string]float64{
		"2.4ghz": 2400.0,
		"5ghz":   5000.0,
		"6ghz":   6000.0,
	}
	
	if freq, exists := frequencies[band]; exists {
		return freq
	}
	return 2400.0
}

func calculateEnvironmentalLoss(distance float64, band string) float64 {
	// Simplified environmental loss calculation
	// In a real implementation, this would consider walls, obstacles, etc.
	
	loss := 0.0
	
	// Add loss based on distance (beyond free space)
	if distance > 10 {
		loss += 2.0 * math.Log10(distance/10) // 2 dB per decade beyond 10m
	}
	
	// Add frequency-dependent indoor loss
	switch band {
	case "2.4ghz":
		loss += 2.0  // 2.4 GHz penetrates walls better
	case "5ghz":
		loss += 5.0  // 5 GHz has more loss indoors
	case "6ghz":
		loss += 8.0  // 6 GHz has highest indoor loss
	}
	
	// Add random variation for realistic modeling
	variation := (rand.Float64() - 0.5) * 4.0 // ±2 dB variation
	loss += variation
	
	return math.Max(0, loss)
}

func classifySignalQuality(rssi int) string {
	if rssi >= -50 {
		return "excellent"
	} else if rssi >= -60 {
		return "good"
	} else if rssi >= -70 {
		return "fair"
	} else if rssi >= -80 {
		return "poor"
	}
	return "none"
}

func calculateCoverageStatistics(signalGrid [][]SignalPoint, threshold int) *CoverageAnalysis {
	totalPoints := len(signalGrid) * len(signalGrid[0])
	excellentCount := 0
	goodCount := 0
	fairCount := 0
	poorCount := 0
	noneCount := 0

	for _, row := range signalGrid {
		for _, point := range row {
			switch point.Quality {
			case "excellent":
				excellentCount++
			case "good":
				goodCount++
			case "fair":
				fairCount++
			case "poor":
				poorCount++
			case "none":
				noneCount++
			}
		}
	}

	analysis := &CoverageAnalysis{
		TotalCoverage:     float64(totalPoints-noneCount) / float64(totalPoints) * 100,
		ExcellentCoverage: float64(excellentCount) / float64(totalPoints) * 100,
		GoodCoverage:      float64(goodCount) / float64(totalPoints) * 100,
		FairCoverage:      float64(fairCount) / float64(totalPoints) * 100,
		PoorCoverage:      float64(poorCount) / float64(totalPoints) * 100,
		WeakAreas:        float64(poorCount) / float64(totalPoints) * 100,
		DeadZones:        float64(noneCount) / float64(totalPoints) * 100,
		InterferenceLevel: calculateInterferenceLevel(signalGrid),
		AnalyzedAt:       time.Now(),
	}

	return analysis
}

func calculateInterferenceLevel(signalGrid [][]SignalPoint) string {
	totalInterference := 0.0
	points := 0

	for _, row := range signalGrid {
		for _, point := range row {
			if len(point.Sources) > 1 {
				// Multiple sources contribute to interference
				totalInterference += float64(len(point.Sources) - 1)
			}
			points++
		}
	}

	avgInterference := totalInterference / float64(points)
	
	if avgInterference > 2.0 {
		return "High"
	} else if avgInterference > 1.0 {
		return "Medium"
	}
	return "Low"
}

func identifyWeakZones(signalGrid [][]SignalPoint, threshold int, mapScale float64) []WeakZone {
	var weakZones []WeakZone
	visited := make([][]bool, len(signalGrid))
	for i := range visited {
		visited[i] = make([]bool, len(signalGrid[0]))
	}

	zoneID := 1
	
	// Find connected regions of weak signal
	for x := 0; x < len(signalGrid); x++ {
		for y := 0; y < len(signalGrid[0]); y++ {
			if !visited[x][y] && signalGrid[x][y].RSSI < threshold {
				zone := exploreWeakZone(signalGrid, visited, x, y, threshold, mapScale)
				if zone.Area > 1.0 { // Only include zones larger than 1 m²
					zone.ID = fmt.Sprintf("weak_zone_%d", zoneID)
					weakZones = append(weakZones, zone)
					zoneID++
				}
			}
		}
	}

	return weakZones
}

func exploreWeakZone(grid [][]SignalPoint, visited [][]bool, startX, startY, threshold int, mapScale float64) WeakZone {
	// Simple flood fill to identify connected weak areas
	var points []Point2D
	var rssiSum int
	var count int
	
	queue := []Point2D{{X: float64(startX), Y: float64(startY)}}
	
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		
		x, y := int(current.X), int(current.Y)
		
		if x < 0 || x >= len(grid) || y < 0 || y >= len(grid[0]) || visited[x][y] {
			continue
		}
		
		if grid[x][y].RSSI >= threshold {
			continue
		}
		
		visited[x][y] = true
		
		// Convert grid coordinates to map coordinates
		mapX := (float64(x) / float64(len(grid)-1)) * 1000
		mapY := (float64(y) / float64(len(grid[0])-1)) * 600
		
		points = append(points, Point2D{X: mapX, Y: mapY})
		rssiSum += grid[x][y].RSSI
		count++
		
		// Add neighbors to queue
		neighbors := []Point2D{
			{X: float64(x-1), Y: float64(y)},
			{X: float64(x+1), Y: float64(y)},
			{X: float64(x), Y: float64(y-1)},
			{X: float64(x), Y: float64(y+1)},
		}
		
		queue = append(queue, neighbors...)
	}
	
	// Calculate zone properties
	avgRSSI := rssiSum / count
	area := float64(count) * math.Pow(mapScale*20, 2) // Approximate area
	
	// Generate SVG polygon points
	svgPoints := ""
	for i, point := range points {
		if i > 0 {
			svgPoints += " "
		}
		svgPoints += fmt.Sprintf("%.1f,%.1f", point.X, point.Y)
	}
	
	// Calculate center
	center := calculateCentroid(points)
	
	zone := WeakZone{
		Points:      svgPoints,
		Area:        area,
		AverageRSSI: avgRSSI,
		Severity:    classifyZoneSeverity(avgRSSI),
		Reason:      generateWeakZoneReason(avgRSSI),
		Center:      center,
	}
	
	return zone
}

func calculateCentroid(points []Point2D) Point2D {
	if len(points) == 0 {
		return Point2D{}
	}
	
	sumX, sumY := 0.0, 0.0
	for _, point := range points {
		sumX += point.X
		sumY += point.Y
	}
	
	return Point2D{
		X: sumX / float64(len(points)),
		Y: sumY / float64(len(points)),
	}
}

func classifyZoneSeverity(avgRSSI int) string {
	if avgRSSI < -90 {
		return "critical"
	} else if avgRSSI < -85 {
		return "high"
	} else if avgRSSI < -80 {
		return "medium"
	}
	return "low"
}

func generateWeakZoneReason(avgRSSI int) string {
	if avgRSSI < -90 {
		return "Dead zone - no usable signal"
	} else if avgRSSI < -85 {
		return "Very weak signal - connectivity issues likely"
	} else if avgRSSI < -80 {
		return "Weak signal - reduced performance"
	}
	return "Marginal signal quality"
}

// ===== PLACEMENT OPTIMIZATION =====

func optimizeDevicePlacement(request OptimizationRequest) ([]PlacementSuggestion, error) {
	log.Printf("Optimizing device placement for %s band with %.1f%% coverage target", 
		request.Band, request.CoverageTarget)

	// Analyze current coverage
	coverageRequest := CoverageRequest{
		Band:      request.Band,
		Threshold: request.SignalThreshold,
		MapScale:  0.1,
	}
	
	currentAnalysis, err := performCoverageAnalysis(coverageRequest)
	if err != nil {
		return nil, fmt.Errorf("failed to analyze current coverage: %v", err)
	}

	// If already meeting target, return minimal suggestions
	if currentAnalysis.TotalCoverage >= request.CoverageTarget {
		return generateMinimalSuggestions(currentAnalysis), nil
	}

	// Generate placement suggestions
	suggestions := []PlacementSuggestion{}
	
	// Strategy 1: Fill coverage gaps
	gapSuggestions := findCoverageGaps(currentAnalysis, request)
	suggestions = append(suggestions, gapSuggestions...)
	
	// Strategy 2: Improve weak zones
	weakZoneSuggestions := improveWeakZones(currentAnalysis, request)
	suggestions = append(suggestions, weakZoneSuggestions...)
	
	// Strategy 3: Load balancing suggestions
	if len(suggestions) < 3 {
		balancingSuggestions := generateLoadBalancingSuggestions(request)
		suggestions = append(suggestions, balancingSuggestions...)
	}

	// Sort by priority and limit results
	suggestions = prioritizeSuggestions(suggestions, request)
	
	if len(suggestions) > 5 {
		suggestions = suggestions[:5]
	}

	return suggestions, nil
}

func findCoverageGaps(analysis *CoverageAnalysis, request OptimizationRequest) []PlacementSuggestion {
	var suggestions []PlacementSuggestion
	
	// Analyze current device positions
	onlineDevices := getOnlineDevices()
	
	// Find areas far from any device
	candidates := []Point2D{
		{X: 200, Y: 150},  // Top-left quadrant
		{X: 800, Y: 150},  // Top-right quadrant
		{X: 200, Y: 450},  // Bottom-left quadrant
		{X: 800, Y: 450},  // Bottom-right quadrant
		{X: 500, Y: 300},  // Center
	}
	
	for i, candidate := range candidates {
		// Check if this position would improve coverage
		improvement := estimateCoverageImprovement(candidate, onlineDevices, request.Band)
		
		if improvement > 5.0 { // Only suggest if significant improvement
			suggestion := PlacementSuggestion{
				ID:                  fmt.Sprintf("gap_fill_%d", i+1),
				X:                   candidate.X,
				Y:                   candidate.Y,
				DeviceType:          "agent",
				PredictedRadius:     calculatePredictedRadius(candidate, request.Band),
				PredictedQuality:    "Good",
				InterferenceRisk:    "Low",
				CoverageImprovement: improvement,
				Priority:            int(improvement / 2),
				Reason:              "Fill coverage gap in underserved area",
			}
			
			suggestions = append(suggestions, suggestion)
		}
	}
	
	return suggestions
}

func improveWeakZones(analysis *CoverageAnalysis, request OptimizationRequest) []PlacementSuggestion {
	var suggestions []PlacementSuggestion
	
	for i, weakZone := range analysis.WeakZones {
		if weakZone.Severity == "high" || weakZone.Severity == "critical" {
			// Suggest placement near the center of weak zone
			suggestion := PlacementSuggestion{
				ID:                  fmt.Sprintf("weak_zone_%d", i+1),
				X:                   weakZone.Center.X,
				Y:                   weakZone.Center.Y,
				DeviceType:          "agent",
				PredictedRadius:     25.0,
				PredictedQuality:    "Good",
				InterferenceRisk:    "Low",
				CoverageImprovement: 15.0,
				Priority:            8,
				Reason:              fmt.Sprintf("Improve %s weak zone (%.1f m²)", weakZone.Severity, weakZone.Area),
			}
			
			suggestions = append(suggestions, suggestion)
		}
	}
	
	return suggestions
}

func generateLoadBalancingSuggestions(request OptimizationRequest) []PlacementSuggestion {
	suggestions := []PlacementSuggestion{
		{
			ID:                  "load_balance_1",
			X:                   350,
			Y:                   200,
			DeviceType:          "agent",
			PredictedRadius:     20.0,
			PredictedQuality:    "Good",
			InterferenceRisk:    "Medium",
			CoverageImprovement: 8.0,
			Priority:            6,
			Reason:              "Improve load distribution and reduce congestion",
		},
	}
	
	return suggestions
}

func generateMinimalSuggestions(analysis *CoverageAnalysis) []PlacementSuggestion {
	return []PlacementSuggestion{
		{
			ID:                  "optimization_1",
			X:                   600,
			Y:                   250,
			DeviceType:          "agent",
			PredictedRadius:     22.0,
			PredictedQuality:    "Excellent",
			InterferenceRisk:    "Low",
			CoverageImprovement: 3.0,
			Priority:            4,
			Reason:              "Fine-tune coverage for optimal performance",
		},
	}
}

func estimateCoverageImprovement(position Point2D, devices []Device, band string) float64 {
	// Simplified estimation of coverage improvement
	// In practice, this would run a full coverage simulation
	
	nearestDistance := math.Inf(1)
	for _, device := range devices {
		devicePos := getDeviceMapPosition(device)
		distance := calculateEuclideanDistance(position.X, position.Y, devicePos.X, devicePos.Y)
		if distance < nearestDistance {
			nearestDistance = distance
		}
	}
	
	// More improvement for positions far from existing devices
	if nearestDistance > 200 {
		return 20.0
	} else if nearestDistance > 100 {
		return 12.0
	} else if nearestDistance > 50 {
		return 8.0
	}
	return 3.0
}

func calculatePredictedRadius(position Point2D, band string) float64 {
	// Simplified radius calculation
	baseRadius := map[string]float64{
		"2.4ghz": 30.0,
		"5ghz":   25.0,
		"6ghz":   20.0,
	}
	
	if radius, exists := baseRadius[band]; exists {
		return radius
	}
	return 25.0
}

func prioritizeSuggestions(suggestions []PlacementSuggestion, request OptimizationRequest) []PlacementSuggestion {
	// Sort by priority (higher is better)
	sort.Slice(suggestions, func(i, j int) bool {
		return suggestions[i].Priority > suggestions[j].Priority
	})
	
	return suggestions
}

// ===== UTILITY FUNCTIONS =====

func getOnlineDevices() []Device {
	var onlineDevices []Device
	for _, device := range devices {
		if device.Status == "Online" {
			onlineDevices = append(onlineDevices, device)
		}
	}
	return onlineDevices
}

func getDeviceMapPosition(device Device) Point2D {
	// Convert device location to map coordinates
	if device.Location.Position3D.X != 0 || device.Location.Position3D.Y != 0 {
		// Convert 3D position to 2D map coordinates
		x := (device.Location.Position3D.X / 0.1) + 500 // Assuming map center at 500,300
		y := (device.Location.Position3D.Y / 0.1) + 300
		return Point2D{
			X: math.Max(0, math.Min(1000, x)),
			Y: math.Max(0, math.Min(600, y)),
		}
	}
	
	// Default positions based on MAC address
	positions := map[string]Point2D{
		"AA:BB:CC:00:00:01": {X: 200, Y: 300},
		"AA:BB:CC:00:00:02": {X: 500, Y: 200},
		"AA:BB:CC:00:00:03": {X: 750, Y: 400},
	}
	
	if pos, exists := positions[device.MAC]; exists {
		return pos
	}
	
	// Random position if not found
	return Point2D{X: 100, Y: 100}
}

func calculateEuclideanDistance(x1, y1, x2, y2 float64) float64 {
	return math.Sqrt(math.Pow(x2-x1, 2) + math.Pow(y2-y1, 2))
}

func analyzeCurrentCoverage() {
	request := CoverageRequest{
		Band:      "2.4ghz",
		Threshold: -70,
		MapScale:  0.1,
	}
	
	analysis, err := performCoverageAnalysis(request)
	if err != nil {
		log.Printf("Failed to analyze coverage: %v", err)
		return
	}
	
	coverageMutex.Lock()
	currentCoverage = analysis
	coverageMutex.Unlock()
	
	log.Printf("Coverage analysis completed: %.1f%% total coverage", analysis.TotalCoverage)
}

func initWirelessSettings() {
	wirelessProfiles = getDefaultWirelessProfiles()
	//radioConfigs = getDefaultRadioConfigs()
	advancedSettings = getDefaultAdvancedSettings()
	log.Printf("Initialized wireless settings with %d profiles", len(wirelessProfiles))
}

// ===== WIRELESS PROFILE HANDLERS =====
func getWirelessProfilesHandler(w http.ResponseWriter, r *http.Request) {

    // formate get SSID tree
    ssidCmd := C.CString("get_ssid OneWifiMesh")
    defer C.free(unsafe.Pointer(ssidCmd))

    // Get SSID
    ssidTree := C.exec(ssidCmd, C.strlen(ssidCmd), nil)
    if ssidTree == nil {
        http.Error(w, "Failed to fetch ssid tree", http.StatusInternalServerError)
        return
    }

    switch r.Method {
        case http.MethodGet:
            log.Println("Received GET request for get SSID\n")

            // Parse NetworkSSIDList
            ssidHaulConfig := getConfiguredHauls(ssidTree)

            response := map[string]interface{}{
                "haulConfig": ssidHaulConfig,
                "total":     len(ssidHaulConfig),
            }

            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(response)

        case http.MethodPost:
            log.Println("Received POST request to update SSID config")

            var payload []HaulConfig

            if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
                http.Error(w, "Invalid request payload", http.StatusBadRequest)
                return
            }

            for _, haul := range payload {
                if err := validateSSID(haul.SSID); err != nil {
                    http.Error(w, fmt.Sprintf("Invalid SSID for %s: %v", haul.HaulType, err), http.StatusBadRequest)
                    return
                }
                if err := validatePassPhrase(haul.PassPhrase); err != nil {
                    http.Error(w, fmt.Sprintf("Invalid PassPhrase for %s: %v", haul.HaulType, err), http.StatusBadRequest)
                    return
                }
                if err := updateNetworkSSIDList(ssidTree, haul, true); err != nil {
                    http.Error(w, fmt.Sprintf("Update failed for %s: %v", haul.HaulType, err), http.StatusInternalServerError)
                    return
                }
            }

            if applyNetworkNameConfig(ssidTree) != true {
                http.Error(w, fmt.Sprintf("Failed to update networkssid list"), http.StatusInternalServerError)
            }

            // Return success response
            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": true,
                "message": "Profile updated successfully",
            })

        default:
            http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
    }
}

// ===== RADIO CONFIGURATION HANDLERS =====
func getRadioConfigsHandler(w http.ResponseWriter, r *http.Request) {
    wirelessMutex.RLock()
    defer wirelessMutex.RUnlock()

    // Fetch tree for previous configuration tree
    get_channel_Pref_cmd := C.CString("get_channel OneWifiMesh 1")
    defer C.free(unsafe.Pointer(get_channel_Pref_cmd))
    wifiChannelUpdateTree := C.exec(get_channel_Pref_cmd, C.strlen(get_channel_Pref_cmd), nil)

    switch r.Method {
        case http.MethodGet:
            log.Println("Received GET request for get SSID\n")
            var configs []RadioConfig

            // formate get channel tree
            wifiChannelCmd := C.CString("get_channel OneWifiMesh 3")
            defer C.free(unsafe.Pointer(wifiChannelCmd))

            // Get SSID //Note: observed crash here one time
            wifiChannelTree := C.exec(wifiChannelCmd, C.strlen(wifiChannelCmd), nil)
            if wifiChannelTree == nil {
                http.Error(w, "Failed to fetch channel tree", http.StatusInternalServerError)
                return
            }

            //Get the DeviceList node
            deviceListTree := C.get_network_tree_by_key(wifiChannelTree, C.CString("DeviceList"))
            capabilityMap := getChannelCapabilityFromTree(deviceListTree)

            bandLabelMap := map[int]string{0: "2.4GHz", 1: "5GHz", 3: "6GHz"}

            prevConfigMap := getConfiguredChannels(wifiChannelUpdateTree)

            for band, classMap := range capabilityMap {
                var supportedClasses []ClassInfo
                for _, item := range classMap {
                    supportedClasses = append(supportedClasses, ClassInfo{
                        Class:   item.class,
                        Channel: item.channelList,
                    })
                }
                bandEntry := RadioConfig{
                    Band:       bandLabelMap[band],
                    DeviceList: make([]WifiChannelConfig, 0, len(prevConfigMap)),
                }
                for _, devPrev := range prevConfigMap {
                    bandEntry.DeviceList = append(bandEntry.DeviceList, WifiChannelConfig{
                        DeviceID:       devPrev.DeviceID,
                        SupportedClass: supportedClasses,
                        SelectedConfig: filterDeviceSelectionByBand(devPrev, band),
                    })
                }
                configs =  append(configs, bandEntry)
            }

            response := map[string]interface{}{
                "radios":    configs,
                "timestamp": time.Now(),
            }

            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(response)

        case http.MethodPost:
            log.Println("Received POST request to update channel config")

            var payload []channelConfig

            if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
                http.Error(w, "Invalid request payload", http.StatusBadRequest)
                return
            }

            if updateAnticipatedChannelPreference(wifiChannelUpdateTree, payload) != nil {
                http.Error(w, "update Anticipated Channel Preference failed", http.StatusBadRequest)
                return
            }

            applyChannelConfig(wifiChannelUpdateTree)

           // Return success response
            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": true,
                "message": "Radio profile updated successfully",
            })

        default:
            http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
    }
}

func updateRadioConfigHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	band := vars["band"]

	var config RadioConfig
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	wirelessMutex.Lock()
	defer wirelessMutex.Unlock()

	// Validate configuration
	if err := validateRadioConfig(&config); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	radioConfigs[band] = &config

	// Broadcast update
	broadcastWirelessUpdate("radio_config_updated", map[string]interface{}{
		"band":   band,
		"config": config,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": fmt.Sprintf("Radio configuration for %s updated", band),
	})
}

// ===== ADVANCED SETTINGS HANDLERS =====

func getAdvancedWirelessSettingsHandler(w http.ResponseWriter, r *http.Request) {
	wirelessMutex.RLock()
	defer wirelessMutex.RUnlock()

	response := map[string]interface{}{
		"settings":  advancedSettings,
		"timestamp": time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func updateAdvancedWirelessSettingsHandler(w http.ResponseWriter, r *http.Request) {
	var settings AdvancedWirelessSettings
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	wirelessMutex.Lock()
	defer wirelessMutex.Unlock()

	settings.UpdatedAt = time.Now()
	advancedSettings = &settings

	// Broadcast update
	broadcastWirelessUpdate("advanced_settings_updated", settings)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Advanced wireless settings updated",
	})
}

// ===== CHANNEL SCANNING HANDLERS =====

func startChannelScanHandler(w http.ResponseWriter, r *http.Request) {
	var scanRequest ChannelScanRequest
	if err := json.NewDecoder(r.Body).Decode(&scanRequest); err != nil {
		// Use default scan parameters
		scanRequest = ChannelScanRequest{
			ScanDuration: 30,
			Bands:        []string{"2.4GHz", "5GHz", "6GHz"},
			PassiveScan:  false,
		}
	}

	// Validate scan request
	if scanRequest.ScanDuration < 10 || scanRequest.ScanDuration > 300 {
		scanRequest.ScanDuration = 30
	}

	go performChannelScan(scanRequest)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Channel scan started",
		"duration": scanRequest.ScanDuration,
	})
}

func getChannelScanResultsHandler(w http.ResponseWriter, r *http.Request) {
	wirelessMutex.RLock()
	defer wirelessMutex.RUnlock()

	if lastScanResults == nil {
		http.Error(w, "No scan results available", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"results": lastScanResults,
	})
}

// ===== COMPLETE WIRELESS CONFIG HANDLERS =====

func getWirelessConfigHandler(w http.ResponseWriter, r *http.Request) {
	wirelessMutex.RLock()
	defer wirelessMutex.RUnlock()

	response := map[string]interface{}{
		"profiles":           wirelessProfiles,
		"radio_configs":      radioConfigs,
		"advanced_settings":  advancedSettings,
		"last_scan_results":  lastScanResults,
		"timestamp":          time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func updateWirelessConfigHandler(w http.ResponseWriter, r *http.Request) {
	var configUpdate struct {
		RadioConfigs     map[string]*RadioConfig   `json:"radio_configs,omitempty"`
		AdvancedSettings *AdvancedWirelessSettings `json:"advanced_settings,omitempty"`
		NetworkProfiles  []WirelessProfile         `json:"network_profiles,omitempty"`
	}

	if err := json.NewDecoder(r.Body).Decode(&configUpdate); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	wirelessMutex.Lock()
	defer wirelessMutex.Unlock()

	// Update radio configurations
	if configUpdate.RadioConfigs != nil {
		for band, config := range configUpdate.RadioConfigs {
			if err := validateRadioConfig(config); err != nil {
				http.Error(w, fmt.Sprintf("Invalid radio config for %s: %v", band, err), http.StatusBadRequest)
				return
			}
			radioConfigs[band] = config
		}
	}

	// Update advanced settings
	if configUpdate.AdvancedSettings != nil {
		configUpdate.AdvancedSettings.UpdatedAt = time.Now()
		advancedSettings = configUpdate.AdvancedSettings
	}

	// Update network profiles
	if configUpdate.NetworkProfiles != nil {
		for _, profile := range configUpdate.NetworkProfiles {
			if err := validateWirelessProfile(&profile); err != nil {
				http.Error(w, fmt.Sprintf("Invalid profile %s: %v", profile.Name, err), http.StatusBadRequest)
				return
			}
		}
		wirelessProfiles = configUpdate.NetworkProfiles
	}

	// Broadcast complete update
	broadcastWirelessUpdate("config_updated", map[string]interface{}{
		"radio_configs":     radioConfigs,
		"advanced_settings": advancedSettings,
		"profiles":          wirelessProfiles,
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "Wireless configuration updated successfully",
	})
}

// ===== WIRELESS Policy HANDLERS =====
func getWirelessPolicyHandler(w http.ResponseWriter, r *http.Request) {

    // formate get policy tree
    policyCmd := C.CString("get_policy OneWifiMesh")
    defer C.free(unsafe.Pointer(policyCmd))

    // GET policy
    policyTree := C.exec(policyCmd, C.strlen(policyCmd), nil)
    if policyTree == nil {
        http.Error(w, "Failed to fetch ssid tree", http.StatusInternalServerError)
        return
    }

    //Network node
    cNetwork := C.CString("Network")
    defer C.free(unsafe.Pointer(cNetwork))
    networkNode := C.get_network_tree_by_key(policyTree, cNetwork)
    if networkNode == nil {
        return
    }

    // DeviceList node
    cDeviceList := C.CString("DeviceList")
    defer C.free(unsafe.Pointer(cDeviceList))
    deviceListNode := C.get_network_tree_by_key(policyTree, cDeviceList)
    if deviceListNode == nil {
        return
    }

    switch r.Method {
        case http.MethodGet:
            log.Println("Received GET request for get policy\n")

            configs := getPolicyConfiguration(deviceListNode)

            response := map[string]interface{}{
                "policyConfig": configs,
                "total":     len(configs),
            }

            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(response)

        case http.MethodPost:
            log.Println("Received POST request to update SSID policy")

            var payload []wifiPolicyConfig

            if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
                http.Error(w, "Invalid request payload", http.StatusBadRequest)
                return
            }

            for _, policy := range payload {
                log.Printf("Payload: %+v\n", policy)
                if err := updatePolicySettings(deviceListNode, policy); err != nil {
                    http.Error(w, "Policy update failed", http.StatusInternalServerError)
                    return
                }
            }

            if applyWifiPolicyConfig(policyTree) != true {
                http.Error(w, fmt.Sprintf("Failed to update wifi policy"), http.StatusInternalServerError)
            }

            // Return success response
            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(map[string]interface{}{
                "success": true,
                "message": "Policy updated successfully",
            })

        default:
            http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
    }
}

// ===== VALIDATION FUNCTIONS =====

func validateWirelessProfile(profile *WirelessProfile) error {
	if profile.Name == "" {
		return fmt.Errorf("profile name is required")
	}

	if profile.SSID == "" {
		return fmt.Errorf("SSID is required")
	}

	if len(profile.SSID) > 32 {
		return fmt.Errorf("SSID must be 32 characters or less")
	}

	validSecurityTypes := []string{"WPA3-SAE", "WPA3-Enterprise", "WPA2-PSK", "Enhanced-Open", "Open"}
	validSecurity := false
	for _, validType := range validSecurityTypes {
		if profile.SecurityType == validType {
			validSecurity = true
			break
		}
	}
	if !validSecurity {
		return fmt.Errorf("invalid security type")
	}

	// Validate passphrase for security types that require it
	if profile.SecurityType == "WPA3-SAE" || profile.SecurityType == "WPA2-PSK" {
		if profile.Passphrase == "" {
			return fmt.Errorf("passphrase is required for %s", profile.SecurityType)
		}
		if len(profile.Passphrase) < 8 || len(profile.Passphrase) > 63 {
			return fmt.Errorf("passphrase must be 8-63 characters")
		}
	}

	if profile.VlanID < 1 || profile.VlanID > 4094 {
		return fmt.Errorf("VLAN ID must be between 1 and 4094")
	}

	return nil
}

func validateRadioConfig(config *RadioConfig) error {
	validBands := []string{"2.4GHz", "5GHz", "6GHz"}
	validBand := false
	for _, band := range validBands {
		if config.Band == band {
			validBand = true
			break
		}
	}
	if !validBand {
		return fmt.Errorf("invalid band: %s", config.Band)
	}

	// Validate channel based on band
	switch config.Band {
	case "2.4GHz":
		validChannels := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14}
		if !contains(validChannels, config.Channel) {
			return fmt.Errorf("invalid 2.4GHz channel: %d", config.Channel)
		}
		validWidths := []int{20, 40}
		if !contains(validWidths, config.ChannelWidth) {
			return fmt.Errorf("invalid channel width for 2.4GHz: %d", config.ChannelWidth)
		}
	case "5GHz":
		// Simplified validation - in production, this would be more comprehensive
		if config.Channel < 32 || config.Channel > 173 {
			return fmt.Errorf("invalid 5GHz channel: %d", config.Channel)
		}
		validWidths := []int{20, 40, 80, 160}
		if !contains(validWidths, config.ChannelWidth) {
			return fmt.Errorf("invalid channel width for 5GHz: %d", config.ChannelWidth)
		}
	case "6GHz":
		if config.Channel < 1 || config.Channel > 233 {
			return fmt.Errorf("invalid 6GHz channel: %d", config.Channel)
		}
		validWidths := []int{20, 40, 80, 160, 320}
		if !contains(validWidths, config.ChannelWidth) {
			return fmt.Errorf("invalid channel width for 6GHz: %d", config.ChannelWidth)
		}
	}

	if config.TxPowerDbm < 1 || config.TxPowerDbm > 30 {
		return fmt.Errorf("invalid TX power: %d dBm", config.TxPowerDbm)
	}

	return nil
}

// ===== UTILITY FUNCTIONS =====

func generateProfileID() string {
	return fmt.Sprintf("profile_%d", time.Now().UnixNano())
}

func contains(slice []int, item int) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func performChannelScan(request ChannelScanRequest) {
	log.Printf("Starting channel scan for %d seconds", request.ScanDuration)

	// Simulate channel scanning
	scanResults := &ChannelScanResults{
		ScanTime:        time.Now(),
		Duration:        request.ScanDuration,
		Results:         make(map[string]*BandScanResults),
		Recommendations: make(map[string]*ChannelRecommendation),
	}

	// Generate simulated scan results for each band
	for _, band := range request.Bands {
		bandResults := generateBandScanResults(band)
		scanResults.Results[band] = bandResults
		
		// Generate recommendation
		recommendation := generateChannelRecommendation(bandResults)
		scanResults.Recommendations[band] = recommendation
	}

	// Sleep to simulate scan duration
	time.Sleep(time.Duration(request.ScanDuration) * time.Second)

	wirelessMutex.Lock()
	lastScanResults = scanResults
	wirelessMutex.Unlock()

	// Broadcast scan completion
	broadcastWirelessUpdate("channel_scan_completed", scanResults)

	log.Printf("Channel scan completed with %d band results", len(scanResults.Results))
}

func generateBandScanResults(band string) *BandScanResults {
	results := &BandScanResults{
		Band:         band,
		Channels:     []ChannelInfo{},
		Interference: 0.0,
		NoiseFloor:   -95,
	}

	// Generate channel data based on band
	switch band {
	case "2.4GHz":
		channels := []int{1, 6, 11} // Common non-overlapping channels
		for _, ch := range channels {
			utilization := 20.0 + float64(ch)*5.0 + (float64(time.Now().Unix()%100))/10.0
			if utilization > 100 {
				utilization = 100
			}
			
			results.Channels = append(results.Channels, ChannelInfo{
				Channel:      ch,
				Frequency:    2412 + (ch-1)*5,
				DFSRequired:  false,
				MaxTxPower:   20,
				Availability: "Available",
				Utilization:  utilization,
				NoiseFloor:   -95 + int(utilization/10),
			})
		}
		results.Interference = 0.15
	case "5GHz":
		channels := []int{36, 40, 44, 48, 149, 153, 157, 161}
		for _, ch := range channels {
			utilization := 10.0 + float64(ch)/10.0 + (float64(time.Now().Unix()%50))/10.0
			if utilization > 100 {
				utilization = 100
			}
			
			results.Channels = append(results.Channels, ChannelInfo{
				Channel:      ch,
				Frequency:    5000 + ch*5,
				DFSRequired:  ch >= 52 && ch <= 144,
				MaxTxPower:   24,
				Availability: "Available",
				Utilization:  utilization,
				NoiseFloor:   -98 + int(utilization/15),
			})
		}
		results.Interference = 0.08
	case "6GHz":
		channels := []int{37, 41, 45, 49, 93, 97}
		for _, ch := range channels {
			utilization := 2.0 + float64(ch)/20.0 + (float64(time.Now().Unix()%20))/10.0
			if utilization > 100 {
				utilization = 100
			}
			
			results.Channels = append(results.Channels, ChannelInfo{
				Channel:      ch,
				Frequency:    5950 + ch*5,
				DFSRequired:  false,
				MaxTxPower:   30,
				Availability: "Available",
				Utilization:  utilization,
				NoiseFloor:   -100 + int(utilization/20),
			})
		}
		results.Interference = 0.02
	}

	return results
}

func generateChannelRecommendation(bandResults *BandScanResults) *ChannelRecommendation {
	if len(bandResults.Channels) == 0 {
		return &ChannelRecommendation{
			RecommendedChannel:  1,
			Reason:             "No scan data available",
			ExpectedImprovement: 0,
		}
	}

	// Find channel with lowest utilization
	bestChannel := bandResults.Channels[0]
	for _, channel := range bandResults.Channels {
		if channel.Utilization < bestChannel.Utilization {
			bestChannel = channel
		}
	}

	reason := fmt.Sprintf("Lowest utilization (%.1f%%)", bestChannel.Utilization)
	if bestChannel.Utilization < 20 {
		reason += " - Excellent choice"
	} else if bestChannel.Utilization < 50 {
		reason += " - Good choice"
	} else {
		reason += " - Best available option"
	}

	return &ChannelRecommendation{
		RecommendedChannel:  bestChannel.Channel,
		Reason:             reason,
		ExpectedImprovement: math.Max(0, 80.0-bestChannel.Utilization),
	}
}

func broadcastWirelessUpdate(updateType string, data interface{}) {
	message := map[string]interface{}{
		"type":      "wireless_update",
		"subtype":   updateType,
		"data":      data,
		"timestamp": time.Now(),
	}

	broadcastMessage(message)
}

// ===== DEFAULT DATA GENERATORS =====

func getDefaultWirelessProfiles() []WirelessProfile {
	return []WirelessProfile{
		{
			ID:           "profile_home",
			Name:         "Home Network",
			SSID:         "EasyMesh-Home",
			SecurityType: "WPA3-SAE",
			Passphrase:   "SecureHome2024!",
			VlanID:       1,
			Hidden:       false,
			GuestNetwork: false,
			Enabled:      true,
			Bands:        []string{"2.4GHz", "5GHz", "6GHz"},
			CreatedAt:    time.Now(),
			UpdatedAt:    time.Now(),
		},
		{
			ID:                "profile_guest",
			Name:              "Guest Network",
			SSID:              "EasyMesh-Guest",
			SecurityType:      "WPA3-SAE",
			Passphrase:        "Guest2024!",
			VlanID:            20,
			Hidden:            false,
			GuestNetwork:      true,
			Enabled:           true,
			BandwidthLimitMbps: 50,
			Bands:             []string{"2.4GHz", "5GHz"},
			DeviceIsolation:   true,
			CaptivePortal: &CaptivePortal{
				Enabled:           true,
				SplashPage:        "default",
				TermsAcceptance:   true,
				SessionTimeoutMin: 240,
			},
			TimeRestriction: &TimeRestriction{
				Enabled:      true,
				AllowedHours: "08:00-22:00",
				AllowedDays:  []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"},
			},
			CreatedAt: time.Now(),
			UpdatedAt: time.Now(),
		},
	}
}

func getDefaultRadioConfigs() map[string]*RadioConfig {
	return map[string]*RadioConfig{
		"2.4GHz": {
			Band:            "2.4GHz",
			Enabled:         true,
			AutoChannel:     true,
			Channel:         6,
			ChannelWidth:    40,
			TxPowerAuto:     true,
			TxPowerDbm:      20,
			CountryCode:     "US",
			BeaconInterval:  100,
			DTIMPeriod:      2,
			RTSThreshold:    2347,
			FragThreshold:   2346,
			//SupportedChannels: generateSupportedChannels("2.4GHz"),
		},
		"5GHz": {
			Band:            "5GHz",
			Enabled:         true,
			AutoChannel:     true,
			Channel:         149,
			ChannelWidth:    80,
			TxPowerAuto:     true,
			TxPowerDbm:      24,
			CountryCode:     "US",
			BeaconInterval:  100,
			DTIMPeriod:      2,
			RTSThreshold:    2347,
			FragThreshold:   2346,
			DFSEnabled:      true,
			//SupportedChannels: generateSupportedChannels("5GHz"),
		},
		"6GHz": {
			Band:            "6GHz",
			Enabled:         true,
			AutoChannel:     true,
			Channel:         37,
			ChannelWidth:    160,
			TxPowerAuto:     true,
			TxPowerDbm:      30,
			CountryCode:     "US",
			BeaconInterval:  100,
			DTIMPeriod:      2,
			RTSThreshold:    2347,
			FragThreshold:   2346,
			PSCOnly:         false,
			WiFi7Features: &WiFi7Features{
				MLOEnabled:        true,
				MultiRUEnabled:    true,
				PuncturedPreamble: true,
				Support320MHz:     false,
			},
			//SupportedChannels: generateSupportedChannels("6GHz"),
		},
	}
}

func generateSupportedChannels(band string) []ChannelInfo {
	var channels []ChannelInfo

	switch band {
	case "2.4GHz":
		for ch := 1; ch <= 11; ch++ {
			channels = append(channels, ChannelInfo{
				Channel:      ch,
				Frequency:    2412 + (ch-1)*5,
				DFSRequired:  false,
				MaxTxPower:   20,
				Availability: "Available",
			})
		}
	case "5GHz":
		channelList := []int{36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165}
		for _, ch := range channelList {
			channels = append(channels, ChannelInfo{
				Channel:      ch,
				Frequency:    5000 + ch*5,
				DFSRequired:  ch >= 52 && ch <= 144,
				MaxTxPower:   24,
				Availability: "Available",
			})
		}
	case "6GHz":
		for ch := 1; ch <= 233; ch += 4 {
			channels = append(channels, ChannelInfo{
				Channel:      ch,
				Frequency:    5950 + ch*5,
				DFSRequired:  false,
				MaxTxPower:   30,
				Availability: "Available",
			})
		}
	}

	return channels
}

func getDefaultAdvancedSettings() *AdvancedWirelessSettings {
	return &AdvancedWirelessSettings{
		BandSteering: &BandSteeringConfig{
			Enabled:               true,
			Policy:                "balanced",
			RSSIThreshold2G4:      -70,
			RSSIThreshold5G:       -65,
			RSSIThreshold6G:       -60,
			UtilizationThreshold:  75.0,
			BlockTimeSeconds:      30,
			ProbeResponseSuppress: true,
		},
		LoadBalancing: &LoadBalancingConfig{
			Enabled:                  true,
			Algorithm:                "airtime_fairness",
			RebalanceIntervalSeconds: 60,
			ClientCountThreshold:     15,
			UtilizationThreshold:     70.0,
			RSSIDifferenceThreshold:  10,
		},
		AirtimeFairness: true,
		FastTransition:  true,
		OFDMA:          true,
		MUMIMO:         true,
		Beamforming:    true,
		TWT:            true,
		SpatialReuse:   true,
		UpdatedAt:      time.Now(),
	}
}


func loadDevices() {
	file, err := os.Open("/nvram/static/devices.json")
	if err != nil {
		log.Printf("Warning: Could not load devices.json: %v", err)
		devices = getDefaultDevices()
		return
	}
	defer file.Close()

	data, _ := io.ReadAll(file)
	if err := json.Unmarshal(data, &devices); err != nil {
		log.Printf("Error parsing devices.json: %v", err)
		devices = getDefaultDevices()
	}
	log.Printf("Loaded %d devices", len(devices))
}

func loadClients() {
	file, err := os.Open("/nvram/static/clients.json")
	if err != nil {
		log.Printf("Warning: Could not load clients.json: %v", err)
		clients = getSampleClients()
		return
	}
	defer file.Close()

	data, _ := io.ReadAll(file)
	if err := json.Unmarshal(data, &clients); err != nil {
		log.Printf("Error parsing clients.json: %v", err)
		clients = getSampleClients()
	}
	log.Printf("Loaded %d clients", len(clients))
}

func loadSystemConfig() {
	systemConfig = getDefaultSystemConfig()
	log.Printf("Loaded system configuration")
}

// ===== MAIN SERVER =====

func main() {

	// Get the IP address and port number of controller device.
    remoteIP, remotePort, err := getControllerRemoteIP()
    if err != nil {
        remoteIP, remotePort, err = getLocalIP()
        if err != nil {
            log.Printf("Error getting controller IP: %s", err)
            return
        }
    }
    log.Printf("Connecting with controller IP %s and port: %d\n", remoteIP, remotePort)

	// Set remote IP and port for ssh connection
	err = setRemoteIPandPort(remoteIP, remotePort)
	if err != nil {
		fmt.Println("Failed to configure remote IP and port:", err)
		return
	}

	router := mux.NewRouter()

	// Serve static files
	router.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.Dir("/nvram/static/"))))
	router.HandleFunc("/", serveIndex).Methods("GET")

	// API Routes
	api := router.PathPrefix("/api/v1").Subrouter()

	//system setting Wifi Reset
	api.HandleFunc("/controllerIPConfig", controllerIPHandler).Methods("GET", "POST")

	// Device Management
	api.HandleFunc("/devices", getDevicesHandler).Methods("GET")
	api.HandleFunc("/devices/{mac}", getDeviceHandler).Methods("GET")
	api.HandleFunc("/devices/{mac}/reboot", rebootDeviceHandler).Methods("POST")

	// Client Management
	api.HandleFunc("/clients", getClientsHandler).Methods("GET")
	api.HandleFunc("/clients/{mac}", getClientHandler).Methods("GET")
	api.HandleFunc("/clients/{mac}/disconnect", disconnectClientHandler).Methods("POST")
	api.HandleFunc("/clients/{mac}/block", blockClientHandler).Methods("POST")
	api.HandleFunc("/clients/{mac}/unblock", unblockClientHandler).Methods("POST")

    // ===== WIRELESS SETTINGS =====
	
	// Wireless Profile Management
	api.HandleFunc("/wireless/profiles", getWirelessProfilesHandler).Methods("GET", "POST")

	// Radio Configuration
	api.HandleFunc("/wireless/radios", getRadioConfigsHandler).Methods("GET", "POST")
	api.HandleFunc("/wireless/radios/{band}", updateRadioConfigHandler).Methods("PUT")

	// Advanced Wireless Settings
	api.HandleFunc("/wireless/advanced", getAdvancedWirelessSettingsHandler).Methods("GET")
	api.HandleFunc("/wireless/advanced", updateAdvancedWirelessSettingsHandler).Methods("PUT")

	// Channel Scanning
	api.HandleFunc("/wireless/scan", startChannelScanHandler).Methods("POST")
	api.HandleFunc("/wireless/scan/results", getChannelScanResultsHandler).Methods("GET")

	// Complete Wireless Configuration
	api.HandleFunc("/wireless/config", getWirelessConfigHandler).Methods("GET")
	api.HandleFunc("/wireless/config", updateWirelessConfigHandler).Methods("PUT")

	// Wireless Policy settings
	api.HandleFunc("/wifipolicy", getWirelessPolicyHandler).Methods("GET", "POST")

        // ===== NEW COVERAGE MAP ROUTES =====
	
	// Coverage Analysis
	api.HandleFunc("/coverage/analysis", getCoverageAnalysisHandler).Methods("GET")
	api.HandleFunc("/coverage/analyze", analyzeCoverageHandler).Methods("POST")
	
	// Placement Optimization
	api.HandleFunc("/coverage/optimize", optimizePlacementHandler).Methods("POST")
	
	// Floor Plan Management
	api.HandleFunc("/coverage/floorplans", getFloorPlansHandler).Methods("GET")
	api.HandleFunc("/coverage/floorplans", uploadFloorPlanHandler).Methods("POST")
	api.HandleFunc("/coverage/floorplans/{id}", getFloorPlanHandler).Methods("GET")
	api.HandleFunc("/coverage/floorplans/{id}", updateFloorPlanHandler).Methods("PUT")
	api.HandleFunc("/coverage/floorplans/{id}", deleteFloorPlanHandler).Methods("DELETE")
	
	// Coverage Heatmap Data
	api.HandleFunc("/coverage/heatmap", getCoverageHeatmapHandler).Methods("GET")
	api.HandleFunc("/coverage/heatmap/{band}", getBandHeatmapHandler).Methods("GET")
	
	// Device Placement Simulation
	api.HandleFunc("/coverage/simulate", simulateDevicePlacementHandler).Methods("POST")
	api.HandleFunc("/coverage/placement/predict", predictPlacementHandler).Methods("POST")
	
	// Weak Zone Analysis
	api.HandleFunc("/coverage/weakzones", getWeakZonesHandler).Methods("GET")
	api.HandleFunc("/coverage/deadspots", getDeadSpotsHandler).Methods("GET")
	
	// Coverage Reports
	api.HandleFunc("/coverage/report", generateCoverageReportHandler).Methods("GET")
	api.HandleFunc("/coverage/report/pdf", generateCoverageReportPDFHandler).Methods("GET")

	// Existing routes continue...
	api.HandleFunc("/topology", getTopologyHandler).Methods("GET")
	api.HandleFunc("/topology/optimize", optimizeTopologyHandler).Methods("POST")
 
	// Metrics and Monitoring
	api.HandleFunc("/metrics/devices", getDeviceMetricsHandler).Methods("GET")
	api.HandleFunc("/metrics/clients", getClientMetricsHandler).Methods("GET")
	api.HandleFunc("/metrics/performance", getPerformanceMetricsHandler).Methods("GET")
	api.HandleFunc("/metrics/interference", getInterferenceAnalysisHandler).Methods("GET")

               // Per-Device Performance Tracking
        api.HandleFunc("/performance/devices", getAllDevicesPerformanceHandler).Methods("GET")
        api.HandleFunc("/performance/devices/{mac}", getDevicePerformanceHandler).Methods("GET")
        api.HandleFunc("/performance/devices/{mac}/clients", getDeviceClientsPerformanceHandler).Methods("GET")
        api.HandleFunc("/performance/clients/{mac}", getClientPerformanceHandler).Methods("GET")
        api.HandleFunc("/performance/alarms", getPerformanceAlarmsHandler).Methods("GET")
        api.HandleFunc("/performance/alarms/{id}/acknowledge", acknowledgeAlarmHandler).Methods("POST")

	// Configuration
	api.HandleFunc("/config", getSystemConfigHandler).Methods("GET")
	api.HandleFunc("/config", updateSystemConfigHandler).Methods("PUT")

	// Security
	api.HandleFunc("/security/profiles", getSecurityProfilesHandler).Methods("GET")
	api.HandleFunc("/security/threats", getThreatAnalysisHandler).Methods("GET")

	// Firmware Management
	api.HandleFunc("/firmware/status", getFirmwareStatusHandler).Methods("GET")
	api.HandleFunc("/firmware/update", updateFirmwareHandler).Methods("POST")

	// Reports
	api.HandleFunc("/reports/usage", getUsageReportHandler).Methods("GET")
	api.HandleFunc("/reports/performance", getPerformanceReportHandler).Methods("GET")
	// WebSocket
	api.HandleFunc("/ws", websocketHandler)

	// System Operations
	api.HandleFunc("/system/status", getSystemStatusHandler).Methods("GET")
	api.HandleFunc("/system/logs", getSystemLogsHandler).Methods("GET")

	//system setting Wifi Reset
	api.HandleFunc("/wifireset", WifiResetHandler).Methods("GET", "POST")

	// Unassoc STA 
	api.HandleFunc("/unassoc_sta_query", unassocStaQueryHandler).Methods("POST")

	//client assoc ctrl request
	api.HandleFunc("/client_assoc", clientAssocCtrlRequestHandler).Methods("POST")

	// Pass an enrollee DPP URI to the controller/configurator
	api.HandleFunc("/start_dpp", startDppHandler).Methods("POST")

	// Enable CORS
	router.Use(corsMiddleware)

	// Start background tasks
	go startMetricsUpdater()
	go startWebSocketBroadcaster()

	fmt.Printf("🌐 EasyMesh R6 Controller running on http://0.0.0.0:8888\n")
	fmt.Printf("📊 Dashboard: http://0.0.0.0:8888\n")
	fmt.Printf("🔌 WebSocket: ws://0.0.0.0:8888/api/v1/ws\n")

	log.Fatal(http.ListenAndServe("0.0.0.0:8888", router))
}

// ===== MIDDLEWARE =====

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Relaxed CORS for demo; scope for prod
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ===== HANDLERS =====

func serveIndex(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "/nvram/static/index.html")
}

func controllerIPHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method == http.MethodPost {
        var cfg struct {
            IP   string `json:"ip"`
            Port string `json:"port"`
        }

        err := json.NewDecoder(r.Body).Decode(&cfg)
        if err != nil {
            http.Error(w, "Invalid request", http.StatusBadRequest)
            return
        }

        // Apply your logic to configure IP and Port here
        log.Printf("Configuring Controller: IP=%s, Port=%s\n", cfg.IP, cfg.Port)

        // Set remote IP and port for ssh connection
        err = setRemoteIPandPort(cfg.IP, 49153)
        if err != nil {
            log.Printf("Failed to configure remote IP and port: %s", err)
            return
        }

        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(map[string]string{
            "message": "Controller IP and Port configured successfully",
        })
        return
    }

    if r.Method == http.MethodGet {
        remoteIP, remotePort, _ := getControllerRemoteIP()
        port_str := fmt.Sprintf("%d", remotePort)
        w.Header().Set("Content-Type", "application/json")
        json.NewEncoder(w).Encode(map[string]string{
            "ip":   remoteIP,
            "port": port_str,
        })
    }

}
func getDevicesHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	onlineCount := 0
	for _, device := range devices {
		if device.Status == "Online" {
			onlineCount++
		}
	}

	response := map[string]interface{}{
		"devices": devices,
		"total":   len(devices),
		"online":  onlineCount,
		"updated": time.Now(),
	}

	_ = json.NewEncoder(w).Encode(response)
}

func getDeviceHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]

	for _, device := range devices {
		if device.MAC == mac {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(device)
			return
		}
	}

	http.Error(w, "Device not found", http.StatusNotFound)
}

func rebootDeviceHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]

	for i, device := range devices {
		if device.MAC == mac {
			devices[i].Status = "Rebooting"
			devices[i].LastSeen = time.Now()

			broadcastDeviceUpdate(devices[i])

			go func(deviceIndex int) {
				time.Sleep(30 * time.Second)
				devices[deviceIndex].Status = "Online"
				devices[deviceIndex].LastSeen = time.Now()
				broadcastDeviceUpdate(devices[deviceIndex])
			}(i)

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "success",
				"message": "Device reboot initiated",
			})
			return
		}
	}

	http.Error(w, "Device not found", http.StatusNotFound)
}

func getClientsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	activeCount := 0
	for _, client := range clients {
		if time.Since(client.LastActivity) < 5*time.Minute {
			activeCount++
		}
	}

	response := map[string]interface{}{
		"clients": clients,
		"total":   len(clients),
		"active":  activeCount,
		"updated": time.Now(),
	}

	_ = json.NewEncoder(w).Encode(response)
}

func getClientHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]

	for _, client := range clients {
		if client.MAC == mac {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(client)
			return
		}
	}

	http.Error(w, "Client not found", http.StatusNotFound)
}

func disconnectClientHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]

	for i, client := range clients {
		if client.MAC == mac {
			clients = append(clients[:i], clients[i+1:]...)

			broadcastMessage(map[string]interface{}{
				"type":      "client_disconnected",
				"mac":       mac,
				"timestamp": time.Now(),
			})

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status":  "success",
				"message": "Client disconnected",
			})
			return
		}
	}

	http.Error(w, "Client not found", http.StatusNotFound)
}

func blockClientHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]

	systemConfig.SecuritySettings.BlockedMACs = append(systemConfig.SecuritySettings.BlockedMACs, mac)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": "Client blocked",
	})
}

func unblockClientHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]

	for i, blockedMAC := range systemConfig.SecuritySettings.BlockedMACs {
		if blockedMAC == mac {
			systemConfig.SecuritySettings.BlockedMACs = append(
				systemConfig.SecuritySettings.BlockedMACs[:i],
				systemConfig.SecuritySettings.BlockedMACs[i+1:]...,
			)
			break
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": "Client unblocked",
	})
}

func getTopologyHandler(w http.ResponseWriter, r *http.Request) {

    if len(os.Args) > 1 && os.Args[1] == "test" {
        // Parse the static json file and send to JS
        loadTopologyFromStaticJSON(w)
    } else {
        // Parse the live top;ogy data and send to JS
        loadTopologyFromDeviceTree(w)
    }
}

func optimizeTopologyHandler(w http.ResponseWriter, r *http.Request) {
	log.Println("Starting topology optimization...")
	generateMeshTopology()

	broadcastMessage(map[string]interface{}{
		"type":      "topology_optimized",
		"topology":  meshTopology,
		"timestamp": time.Now(),
	})

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":   "success",
		"message":  "Topology optimization completed",
		"topology": meshTopology,
	})
}

func getDeviceMetricsHandler(w http.ResponseWriter, r *http.Request) {
	metrics := make(map[string]interface{})
	for _, device := range devices {
		metrics[device.MAC] = device.Metrics
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"metrics":   metrics,
		"timestamp": time.Now(),
	})
}

func getClientMetricsHandler(w http.ResponseWriter, r *http.Request) {
	metrics := make(map[string]interface{})
	for _, client := range clients {
		metrics[client.MAC] = client.ClientMetrics
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"metrics":   metrics,
		"timestamp": time.Now(),
	})
}

func getPerformanceMetricsHandler(w http.ResponseWriter, r *http.Request) {
	performance := calculatePerformanceMetrics()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(performance)
}

func getInterferenceAnalysisHandler(w http.ResponseWriter, r *http.Request) {
	analysis := map[string]interface{}{
		"bands": map[string]interface{}{
			"2.4GHz": map[string]interface{}{
				"interference_level": 0.15,
				"noise_floor":        -95,
				"sources":            []string{"Microwave Oven", "Bluetooth Devices"},
			},
			"5GHz": map[string]interface{}{
				"interference_level": 0.08,
				"noise_floor":        -98,
				"sources":            []string{"Neighboring APs"},
			},
			"6GHz": map[string]interface{}{
				"interference_level": 0.02,
				"noise_floor":        -100,
				"sources":            []string{},
			},
		},
		"timestamp": time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(analysis)
}

func getSystemConfigHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(systemConfig)
}

func updateSystemConfigHandler(w http.ResponseWriter, r *http.Request) {
	var newConfig SystemConfig
	if err := json.NewDecoder(r.Body).Decode(&newConfig); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	systemConfig = newConfig

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": "System configuration updated",
	})
}

func getSecurityProfilesHandler(w http.ResponseWriter, r *http.Request) {
	profiles := []SecurityProfile{
		{
			ProfileName:    "Enterprise-Grade",
			AuthMethod:     "WPA3-SAE",
			EncryptionType: "AES-256",
			SecurityLevel:  "High",
		},
		{
			ProfileName:    "Consumer-Premium",
			AuthMethod:     "WPA3-SAE",
			EncryptionType: "AES-256",
			SecurityLevel:  "High",
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"profiles":  profiles,
		"timestamp": time.Now(),
	})
}

func getThreatAnalysisHandler(w http.ResponseWriter, r *http.Request) {
	threats := map[string]interface{}{
		"threat_level":     "low",
		"active_threats":   0,
		"blocked_attempts": 5,
		"security_score":   98,
		"timestamp":        time.Now(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(threats)
}

func getFirmwareStatusHandler(w http.ResponseWriter, r *http.Request) {
	status := map[string]interface{}{
		"current_version":  "6.2.1",
		"latest_version":   "6.2.2",
		"update_available": true,
		"timestamp":        time.Now(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func updateFirmwareHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"status":         "success",
		"message":        "Firmware update initiated",
		"estimated_time": "15 minutes",
		"timestamp":      time.Now(),
	})
}

func getUsageReportHandler(w http.ResponseWriter, r *http.Request) {
	timeRange := r.URL.Query().Get("range")
	if timeRange == "" {
		timeRange = "7d"
	}

	report := map[string]interface{}{
		"timeRange":     timeRange,
		"totalData":     "125.4 GB",
		"avgThroughput": "847 Mbps",
		"timestamp":     time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func getPerformanceReportHandler(w http.ResponseWriter, r *http.Request) {
	report := map[string]interface{}{
		"avgLatency":  "3.2 ms",
		"packetLoss":  "0.08%",
		"uptime":      "99.95%",
		"healthScore": calculateHealthScore(),
		"timestamp":   time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(report)
}

func getSystemStatusHandler(w http.ResponseWriter, r *http.Request) {
	onlineDevices := 0
	for _, device := range devices {
		if device.Status == "Online" {
			onlineDevices++
		}
	}

	activeClients := 0
	for _, client := range clients {
		if time.Since(client.LastActivity) < 5*time.Minute {
			activeClients++
		}
	}

	status := map[string]interface{}{
		"controller":     "running",
		"version":        "EasyMesh R6 v1.0.0",
		"protocol":       "IEEE 1905.1 + Multi-AP R6",
		"uptime":         "7 days, 3 hours, 42 minutes",
		"mesh_nodes":     len(devices),
		"online_nodes":   onlineDevices,
		"active_clients": activeClients,
		"health_score":   calculateHealthScore(),
		"timestamp":      time.Now().Format(time.RFC3339),
		"features": map[string]bool{
			"wifi7_support":      true,
			"coordinated_scan":   true,
			"optimized_roaming":  true,
			"traffic_separation": true,
			"advanced_security":  true,
			"ai_optimization":    true,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func getSystemLogsHandler(w http.ResponseWriter, r *http.Request) {
	level := r.URL.Query().Get("level")
	countStr := r.URL.Query().Get("count")

	count := 100
	if countStr != "" {
		if c, err := strconv.Atoi(countStr); err == nil {
			count = c
		}
	}

	logs := []map[string]interface{}{
		{"level": "info", "message": "Client connected: MacBook Pro M3", "timestamp": time.Now().Add(-5 * time.Minute)},
		{"level": "warning", "message": "High channel utilization on 2.4GHz", "timestamp": time.Now().Add(-15 * time.Minute)},
		{"level": "info", "message": "Mesh optimization completed", "timestamp": time.Now().Add(-30 * time.Minute)},
	}

	if level != "" {
		filtered := []map[string]interface{}{}
		for _, l := range logs {
			if l["level"] == level {
				filtered = append(filtered, l)
			}
		}
		logs = filtered
	}

	if len(logs) > count {
		logs = logs[:count]
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"logs":      logs,
		"total":     len(logs),
		"timestamp": time.Now(),
	})
}

/* func: WifiResetHandler()
 * Description:
 * Wifi reset handler to handle GET and POST request from browser
 * returns: NA
 */
func WifiResetHandler(w http.ResponseWriter, r *http.Request) {

    // Get the reset tree
    resetTree := C.exec(C.CString("get_reset OneWifiMesh"), C.strlen(C.CString("get_reset OneWifiMesh")), nil)
    if resetTree == nil {
        http.Error(w, "Failed to fetch reset tree", http.StatusInternalServerError)
        return
    }

    switch r.Method {
        case http.MethodGet:
            log.Println("Received GET request for wifireset")

            // Parse NetworkSSIDList
            ssidHaulConfig := getConfiguredHauls(resetTree)

            type WiFiResetResponse struct {
                SSIDHaulConfig  []HaulConfig `json:"ssidHaulConfig"`
            }

            response := WiFiResetResponse{
                SSIDHaulConfig: ssidHaulConfig,
            }

            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(response)

        case http.MethodPost:
            log.Println("Received POST request to update WiFi reset config")

            var payload WifiResetPayload
            errorsList := []string{}

            if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
                http.Error(w, "Invalid request payload", http.StatusBadRequest)
                return
            }

            for _, haul := range payload.HaulTypes {
                if err := validateSSID(haul.SSID); err != nil {
                    http.Error(w, fmt.Sprintf("Invalid SSID for %s: %v", haul.HaulType, err), http.StatusBadRequest)
                    return
                }
                if err := validatePassPhrase(haul.PassPhrase); err != nil {
                    http.Error(w, fmt.Sprintf("Invalid PassPhrase for %s: %v", haul.HaulType, err), http.StatusBadRequest)
                    return
                }
                if err := updateNetworkSSIDList(resetTree, haul, false); err != nil {
                    http.Error(w, fmt.Sprintf("Update failed for %s: %v", haul.HaulType, err), http.StatusInternalServerError)
                    return
                }
            }

            if applyResetConfig(resetTree) != true {
                msg := fmt.Sprintf("Failed to apply wifi reset config")
                errorsList = append(errorsList, msg)
            }

            w.Header().Set("Content-Type", "application/json")
            if len(errorsList) > 0 {
                // Return failure response with error details
                w.WriteHeader(http.StatusInternalServerError)
                json.NewEncoder(w).Encode(map[string]interface{}{
                    "status":  "failure",
                    "message": "Wi-Fi configuration reset failed",
                    "errors":  errorsList,
                })
            } else {
                // Return success response
                json.NewEncoder(w).Encode(map[string]string{
                    "status":  "success",
                    "message": "Wi-Fi configuration reset successfully",
                })
            }
        default:
            http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
    }
}


/*
 * func: unassocStaQueryHandler()
 *
 * Description:
 * Handles POST /unassoc_sta_query requests.
 * Parses payload and triggers Unassociated STA Link Metrics Query.
 */
func unassocStaQueryHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }

    defer r.Body.Close()
    
    const maxRequestSize = 64 * 1024 // 64 KB
    r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

    var req unassocStaQueryRequest
    log.Printf("[DEBUG][HTTP] Received unassoc STA query request")

    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        http.Error(w, "Invalid request payload", http.StatusBadRequest)
        return
    }

    if req.AlMac == "" {
        http.Error(w, "AlMac required", http.StatusBadRequest)
        return
    }

    if len(req.QueryList) == 0 {
        http.Error(w, "UnassocStaQueryList required", http.StatusBadRequest)
        return
    }

    for _, op := range req.QueryList {

        if len(op.Channels) == 0 {
            http.Error(w, "Each opclass must contain channels", http.StatusBadRequest)
            return
        }

        for _, ch := range op.Channels {

            if len(ch.StaMacList) == 0 {
                http.Error(w, "Each channel must contain STA list", http.StatusBadRequest)
                return
            }
        }
    }

    for i, op := range req.QueryList {
        log.Printf("[DEBUG][HTTP] OpClass[%d]=%d Channels=%d", i, op.OpClass, len(op.Channels))

        for j, ch := range op.Channels {
            log.Printf("[DEBUG][HTTP]   Channel[%d]=%d STA Count=%d", j, ch.Channel, len(ch.StaMacList))
        }
    }

    jsonBytes, err := json.Marshal(req)
    if err != nil {
        log.Printf("[ERROR][HTTP] Failed to marshal request: %v", err)
        http.Error(w, "Failed to process request", http.StatusInternalServerError)
        return
    }

    cJsonStr := C.CString(string(jsonBytes))
    defer C.free(unsafe.Pointer(cJsonStr))

    node := C.get_network_tree(cJsonStr)
    if node == nil {
        http.Error(w, "Failed to create network tree", http.StatusInternalServerError)
        return
    }
    defer C.free_network_tree(node)

    cmd := C.CString("unassoc_sta_query OneWifiMesh")
    defer C.free(unsafe.Pointer(cmd))
    result := C.exec(cmd, C.strlen(cmd), node)

    if result == nil {
        http.Error(w, "Command execution failed", http.StatusInternalServerError)
        return
    }
    defer C.free_network_tree(result)

    //log.Printf("[CLI] Unassoc STA Query sent: %+v", req)

    w.Header().Set("Content-Type", "application/json")

    if err := json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "message": "Unassoc STA Query sent",}); err != nil {
        log.Printf("[ERROR][HTTP] Failed to encode response: %v", err)
    }    
}

/* func: clientAssocCtrlRequestHandler()
 * Description:
 * Handles POST /client_assoc requests. Parses the clientAssocCtrlRequest payload
 * and triggers a 1905 Client Assoc Ctrl Request.
 */
func clientAssocCtrlRequestHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }

    defer r.Body.Close()
    const maxRequestSize = 64 * 1024 // 64 KB
    r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

    var req clientAssocCtrlRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        http.Error(w, "Invalid request payload", http.StatusBadRequest)
        return
    }

    if req.Bssid == "" {
        http.Error(w, "BSSID is required", http.StatusBadRequest)
        return
    }
    if !isValidMac(req.Bssid) {
        http.Error(w, "BSSID must be a valid MAC address (xx:xx:xx:xx:xx:xx)", http.StatusBadRequest)
        return
    }

    if req.AssocControl != 0 && req.AssocControl != 1 {
        http.Error(w, "AssocControl must be 0 (Block) or 1 (Unblock)", http.StatusBadRequest)
        return
    }

    if req.ValidityPeriod < 0 || req.ValidityPeriod > 65535 {
        http.Error(w, "ValidityPeriod must be in range 0..65535", http.StatusBadRequest)
        return
    }

    if len(req.StaMacList) == 0 {
        http.Error(w, "StaMacList cannot be empty", http.StatusBadRequest)
        return
    }

    if len(req.StaMacList) > 20 {
        http.Error(w, "StaMacList exceeds max supported size (20)", http.StatusBadRequest)
        return
    }

    for _, mac := range req.StaMacList {
        if !isValidMac(mac) {
            http.Error(w, "StaMacList must contain valid MAC addresses (xx:xx:xx:xx:xx:xx)", http.StatusBadRequest)
            return
        }
    }
    payload := map[string]interface{}{
        "Bssid":          req.Bssid,
        "AssocControl":   req.AssocControl,
        "ValidityPeriod": req.ValidityPeriod,
        "StaMacList":     req.StaMacList,
    }
    jsonBytes, err := json.Marshal(payload)
    if err != nil {
        http.Error(w, "Failed to serialize client assoc parameters", http.StatusInternalServerError)
        return
    }
    log.Printf("Client Assoc Ctrl Request prepared (bssid=%s sta_count=%d)", req.Bssid, len(req.StaMacList))
    cJsonStr := C.CString(string(jsonBytes))
    defer C.free(unsafe.Pointer(cJsonStr))

    node := C.get_network_tree(cJsonStr)
    if node == nil {
        http.Error(w, "Failed to create network tree for client assoc ctrl request", http.StatusInternalServerError)
        return
    }
    defer C.free_network_tree(node)

    cmd := C.CString("client_assoc OneWifiMesh")
    defer C.free(unsafe.Pointer(cmd))

    result := C.exec(cmd, C.strlen(cmd), node)
    if result == nil {
        http.Error(w, "Client Assoc Ctrl Request command failed", http.StatusInternalServerError)
        return
    }
    defer C.free_network_tree(result)

    log.Printf("Client Assoc Ctrl Request sent: bssid=%s assoc_control=%d validity_period=%d sta_mac_list=%v ",
        req.Bssid, req.AssocControl, req.ValidityPeriod, req.StaMacList )

    w.Header().Set("Content-Type", "application/json")
    if err := json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "message": "Client Assoc Ctrl Request sent",
    }); err != nil {
        log.Printf("[ERROR][HTTP] Failed to encode response: %v", err)
    }
}

func dppPublicKeyOK(key string) bool {
    // The controller decodes K into a 1024-byte buffer.
    if key == "" || strings.ContainsAny(key, " \t\r\n;:") || (len(key)/4)*3 > 1024 {
        return false
    }
    raw, err := base64.StdEncoding.DecodeString(key)
    if err != nil {
        return false
    }

    // Parse the DER SubjectPublicKeyInfo directly so compressed EC points are accepted.
    var spki struct {
        Algorithm struct {
            Algorithm asn1.ObjectIdentifier
            Curve     asn1.ObjectIdentifier
        }
        PublicKey asn1.BitString
    }
    rest, err := asn1.Unmarshal(raw, &spki)
    if err != nil || len(rest) != 0 || spki.Algorithm.Algorithm.String() != "1.2.840.10045.2.1" {
        return false
    }

    size := map[string]int{
        "1.2.840.10045.3.1.1": 24, // P-192
        "1.3.132.0.33":        28, // P-224
        "1.2.840.10045.3.1.7": 32, // P-256
        "1.3.132.0.34":        48, // P-384
        "1.3.132.0.35":        66, // P-521
    }[spki.Algorithm.Curve.String()]
    point := spki.PublicKey.Bytes
    if size == 0 || len(point) == 0 || spki.PublicKey.BitLength != len(point)*8 {
        return false
    }
    switch point[0] {
    case 2, 3:
        return len(point) == 1+size
    case 4:
        return len(point) == 1+2*size
    }
    return false
}

func dppMacOK(mac string) bool {
    if len(mac) != 12 || mac == "000000000000" {
        return false
    }
    for _, c := range mac {
        if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
            return false
        }
    }
    return true
}

func normalizeDppMac(mac string) (string, bool) {
    cleaned := strings.ToLower(strings.TrimSpace(mac))
    if hw, err := net.ParseMAC(cleaned); err == nil && len(hw) == 6 {
        cleaned = strings.ReplaceAll(hw.String(), ":", "")
    }
    if !dppMacOK(cleaned) {
        return "", false
    }
    return cleaned, true
}

func dppVersionOK(version string) bool {
    n, err := strconv.Atoi(version)
    return err == nil && strconv.Itoa(n) == version && n >= 2
}

func dppOptionalURIValueOK(value string) bool {
    return value != "" && !strings.ContainsAny(value, ";:")
}

func dppChannelListOK(list string) bool {
    if !dppChannelListRe.MatchString(list) {
        return false
    }
    pairs := strings.Split(list, ",")
    if len(pairs) > 4 {
        return false
    }
    for _, pair := range pairs {
        parts := strings.Split(pair, "/")
        opClass, errClass := strconv.Atoi(parts[0])
        channel, errChan := strconv.Atoi(parts[1])
        if errClass != nil || errChan != nil || opClass > 255 || channel > 255 {
            return false
        }
    }
    return true
}

func formatDppURI(fields map[string]string) string {
    var b strings.Builder
    b.WriteString("DPP:")
    for _, key := range []string{"V", "M", "C", "I", "H", "B", "K"} {
        value := fields[key]
        if value == "" {
            continue
        }
        b.WriteString(key)
        b.WriteByte(':')
        b.WriteString(value)
        b.WriteByte(';')
    }
    b.WriteByte(';')
    return b.String()
}

func validateDppURIFields(fields map[string]string) error {
    if !dppVersionOK(fields["V"]) {
        return fmt.Errorf("V must be an integer >= 2")
    }
    if !dppMacOK(fields["M"]) {
        return fmt.Errorf("M must be a non-zero MAC as 12 hex digits with no separators")
    }
    if fields["C"] != "" && !dppChannelListOK(fields["C"]) {
        return fmt.Errorf("C must be at most 4 opclass/channel pairs with values 0-255, such as 81/1,115/36")
    }
    if !dppPublicKeyOK(fields["K"]) {
        return fmt.Errorf("K must be the enrollee bootstrap public key as padded base64 DER")
    }
    for _, key := range []string{"I", "H", "B"} {
        if fields[key] != "" && !dppOptionalURIValueOK(fields[key]) {
            return fmt.Errorf("%s must not contain ';' or ':'", key)
        }
    }
    return nil
}

func parseProvidedDppURI(uri string) (map[string]string, error) {
    uri = strings.TrimSpace(uri)
    if !strings.HasPrefix(uri, "DPP:") || !strings.HasSuffix(uri, ";;") {
        return nil, fmt.Errorf("URI must start with DPP: and end with ;;")
    }
    body := uri[len("DPP:") : len(uri)-len(";;")]
    if body == "" {
        return nil, fmt.Errorf("URI must include V, M and K")
    }

    fields := map[string]string{}
    for _, part := range strings.Split(body, ";") {
        pieces := strings.Split(part, ":")
        if len(pieces) != 2 || len(pieces[0]) != 1 || pieces[1] == "" {
            return nil, fmt.Errorf("invalid URI part %q", part)
        }
        key := strings.ToUpper(pieces[0])
        switch key {
        case "V", "M", "C", "I", "H", "B", "K":
        default:
            return nil, fmt.Errorf("unsupported URI field %s", key)
        }
        if _, exists := fields[key]; exists {
            return nil, fmt.Errorf("duplicated URI field %s", key)
        }
        fields[key] = pieces[1]
    }
    if version, ok := fields["V"]; ok {
        n, convErr := strconv.Atoi(version)
        if convErr != nil || n < 2 {
            return nil, fmt.Errorf("V must be an integer >= 2")
        }
        fields["V"] = strconv.Itoa(n)
    }
    if mac, ok := fields["M"]; ok {
        fields["M"] = strings.ToLower(mac)
    }
    if err := validateDppURIFields(fields); err != nil {
        return nil, err
    }
    return fields, nil
}

func dppURIFromRequest(req startDppRequest) (string, error) {
    if strings.TrimSpace(req.URI) != "" {
        fields, err := parseProvidedDppURI(req.URI)
        if err != nil {
            return "", err
        }
        return formatDppURI(fields), nil
    }

    fields := map[string]string{
        "M": strings.TrimSpace(req.M),
        "C": strings.TrimSpace(req.C),
        "K": strings.TrimSpace(req.K),
        "I": strings.TrimSpace(req.I),
        "H": strings.TrimSpace(req.H),
        "B": strings.TrimSpace(req.B),
    }
    if req.V != nil {
        fields["V"] = strconv.Itoa(*req.V)
    }
    if mac, ok := normalizeDppMac(fields["M"]); ok {
        fields["M"] = mac
    }
    if err := validateDppURIFields(fields); err != nil {
        return "", err
    }
    return formatDppURI(fields), nil
}

/* func: startDppHandler()
 * Description:
 * Handles POST /start_dpp. Writes the enrollee DPP URI in the JSON shape
 * dm_dpp_t::decode expects and triggers the existing start_dpp command.
 * The URI is passed through DPPURI_sendable.json because a bootstrap URI
 * does not fit in the 128-byte network-tree string used by client_assoc.
 */
func startDppHandler(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
        return
    }

    defer r.Body.Close()
    const maxRequestSize = 64 * 1024
    r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)

    var req startDppRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        http.Error(w, "Invalid request payload", http.StatusBadRequest)
        return
    }

    uri, err := dppURIFromRequest(req)
    if err != nil {
        http.Error(w, err.Error(), http.StatusBadRequest)
        return
    }

    payload, err := json.Marshal(map[string]string{"URI": uri})
    if err != nil {
        http.Error(w, "Failed to serialize DPP URI", http.StatusInternalServerError)
        return
    }

    wd, err := os.Getwd()
    if err != nil {
        http.Error(w, "Failed to resolve DPP URI file directory", http.StatusInternalServerError)
        return
    }
    uriPath := filepath.Join(wd, dppURIFileName)

    dppStartMu.Lock()
    defer dppStartMu.Unlock()

    if err := os.WriteFile(uriPath, payload, 0644); err != nil {
        log.Printf("Failed to write %s: %v", uriPath, err)
        http.Error(w, "Failed to write DPP URI file", http.StatusInternalServerError)
        return
    }

    cmd := C.CString("start_dpp")
    defer C.free(unsafe.Pointer(cmd))

    result := C.exec(cmd, C.strlen(cmd), nil)
    if result == nil {
        http.Error(w, "Start DPP command failed", http.StatusInternalServerError)
        return
    }
    defer C.free_network_tree(result)

    if status := getTreeValue(result, "Status"); status != "Success" {
        if status == "" {
            status = "Start DPP command failed"
        }
        log.Printf("Start DPP command failed: status=%s file=%s", status, uriPath)
        http.Error(w, status, http.StatusInternalServerError)
        return
    }

    log.Printf("Start DPP sent: uri=%s file=%s", uri, uriPath)

    w.Header().Set("Content-Type", "application/json")
    if err := json.NewEncoder(w).Encode(map[string]interface{}{
        "success": true,
        "message": "Start DPP sent",
        "URI":     uri,
    }); err != nil {
        log.Printf("[ERROR][HTTP] Failed to encode response: %v", err)
    }
}

//------------------------------------------------------------
//                    Helper Functions
//--------------------------------------------------------------

/* func: getConfiguredHauls()
 * Description: it extracts WiFi haul configurations from the given tree.
 * Returns: Array of HaulConfig
 */
func getConfiguredHauls(tree *C.em_network_node_t) []HaulConfig {
    haulConfigs := []HaulConfig{}
    networkssidListNode := C.get_network_tree_by_key(tree, C.CString("NetworkSSIDList"))
    if networkssidListNode == nil {
        return haulConfigs
    }

    for i := 0; i < int(networkssidListNode.num_children); i++ {
        enabled := false
        var bandList []string
        var securityMode string
        var vlanId int
        node := networkssidListNode.child[i]

        // Handle HaulType as list
        haulTypeNode := C.get_network_tree_by_key(node, C.CString("HaulType"))
        if haulTypeNode == nil || int(haulTypeNode.num_children) == 0 {
            continue
        }

        haul := C.GoString(&haulTypeNode.child[0].value_str[0])
        if getTreeValue(node, "Enable") == "true" {
            enabled = true
        } else {
            enabled = false
        }

        // Prase the available band for the haultype
        BandObj := C.get_network_tree_by_key(node, C.CString("Band"))
        if BandObj == nil || int(BandObj.num_children) == 0 {
            continue
        }

        for i:=0; i< int(BandObj.num_children); i++ {
            band := C.GoString(&BandObj.child[i].value_str[0])
            bandList = append(bandList, band+"GHz")
        }

        // Security mode
        securityMode = getTreeValue(node, "AuthType")

        // vlan id
        vlanId       = getKeyIntValue(node, "VLANID")

        config := HaulConfig{
            Enabled: enabled,
            HaulType: haul,
            SSID: getTreeValue(node, "SSID"),
            PassPhrase: getTreeValue(node, "PassPhrase"),
            Bands: bandList,
            SecurityType: securityMode,
            VlanID: vlanId,
        }

        haulConfigs = append(haulConfigs, config)
    }

    return haulConfigs
}

/* func: updateNetworkSSIDList()
 * Description:
 * Searches the NetworkSSIDList for a matching HaulType and updates its SSID and PassPhrase fields.
 * returns: nil on successful update; otherwise an error if the list or matching HaulType is not found.
 */
func updateNetworkSSIDList(networkSSIDTree *C.em_network_node_t, haul HaulConfig,  isWirelessProfileUpdate bool) error {
    networkKey := C.CString("NetworkSSIDList")
    defer C.free(unsafe.Pointer(networkKey))

    ssidListNode := C.get_network_tree_by_key(networkSSIDTree, networkKey)
    if ssidListNode == nil {
        return fmt.Errorf("NetworkSSIDList node not found in reset tree")
    }

    for i := 0; i < int(ssidListNode.num_children); i++ {
        item := ssidListNode.child[i]
        if item == nil {
            continue
        }

        haulKey := C.CString("HaulType")
        haulNode := C.get_network_tree_by_key(item, haulKey)
        C.free(unsafe.Pointer(haulKey))
        if haulNode == nil || int(haulNode.num_children) == 0 {
            continue
        }

        haulTypeStr := C.GoString(&haulNode.child[0].value_str[0])
        if strings.Contains(haulTypeStr,  haul.HaulType) {
            updateNodeValue(item, "SSID",  haul.SSID)
            updateNodeValue(item, "PassPhrase", haul.PassPhrase)
            if (isWirelessProfileUpdate) {
                updateNodeValue(item, "AuthType", haul.SecurityType)
                updateNodeBool(item, "Enable", haul.Enabled)
                updateNodeInt(item, "VLANID", haul.VlanID)
                updateNodeArray(item, "Band", normalizeBandsArray(haul.Bands))
            }
        }
    }
    return nil
}

func normalizeBandsArray(band []string) string {
    // Define sort order
    bandOrder := map[string]int{"2.4": 0, "5": 1, "6": 2}

    // Deduplicate normalized values
    seen := make(map[string]struct{}, len(band))
    for _, b := range band {
        switch b {
        case "2.4GHz":
            seen["2.4"] = struct{}{}
        case "5GHz":
            seen["5"] = struct{}{}
        case "6GHz":
            seen["6"] = struct{}{}
        }
    }

    // Convert map keys to slice
    normalized := make([]string, 0, len(seen))
    for k := range seen {
        normalized = append(normalized, k)
    }

    // Sort by band order
    sort.Slice(normalized, func(i, j int) bool {
        return bandOrder[normalized[i]] < bandOrder[normalized[j]]
    })

    // Return comma-separated string
	return "[" + strings.Join(normalized, ", ") + "]"
}

/* func: updateNodeValue()
 * Description: helper function to set the updated node value
 * Return: NA
 */
func updateNodeValue(parent *C.em_network_node_t, key, newVal string) {
    cKey := C.CString(key)
    defer C.free(unsafe.Pointer(cKey))

    node := C.get_network_tree_by_key(parent, cKey)
    if node == nil {
        log.Printf("Key '%s' not found in tree", key)
        return
    }

    // Safely zero out and copy string into fixed-size buffer
    const bufSize = 256
    buf := (*[bufSize]byte)(unsafe.Pointer(&node.value_str[0]))

    for i := range buf {
        buf[i] = 0
    }
    copy(buf[:], newVal)
}

/* func: updateNodeBool()
 * Description: helper function to set the updated node value for bool
 * Return: NA
 */
func updateNodeBool(parent *C.em_network_node_t, key string, enabled bool) {
    cKey := C.CString(key)
    defer C.free(unsafe.Pointer(cKey))

    node := C.get_network_tree_by_key(parent, cKey)
    if node == nil {
        log.Printf("Key '%s' not found in tree", key)
        return
    }

	if enabled {
		C.set_node_type(node, C.em_network_node_data_type_true)
	} else {
		C.set_node_type(node, C.em_network_node_data_type_false)
	}
}

/* func: updateNodeInt()
 * Description: helper function to set the updated node value for int
 * Return: NA
 */
func updateNodeInt(parent *C.em_network_node_t, key string, val int) {
    cKey := C.CString(key)
    defer C.free(unsafe.Pointer(cKey))

    node := C.get_network_tree_by_key(parent, cKey)
    if node == nil {
        log.Printf("Key '%s' not found in tree", key)
        return
    }
    node.value_int = C.uint(val)
}

/* func: updateNodeArray()
 * Description: helper function to set the updated node value for bool
 * Return: NA
 */
func updateNodeArray(parent *C.em_network_node_t, key string, band string) {
    cKey := C.CString(key)
    defer C.free(unsafe.Pointer(cKey))

    node := C.get_network_tree_by_key(parent, cKey)
    if node == nil {
        log.Printf("Key '%s' not found in tree", key)
        return
    }

	C.set_node_type(node, C.em_network_node_data_type_array_str)
	node.num_children = 0
	C.set_node_array_value(node, C.CString(band))
}

/* func: applyResetConfig()
 * Description:
 * Executes the WiFi reset command on the configuration tree by locating the
 * "wfa-dataelements:Reset" node and invoking the associated reset operation.
 * returns: true if the reset command was successfully executed, otherwise false.
 */
func applyResetConfig(resetTree *C.em_network_node_t) bool {
    resetKey := C.CString("wfa-dataelements:Reset")
    cmd := C.CString("reset OneWifiMesh")
    defer C.free(unsafe.Pointer(resetKey))
    defer C.free(unsafe.Pointer(cmd))

    resetNode := C.get_network_tree_by_key(resetTree, resetKey)
    if resetNode == nil {
        log.Println("Reset node not found")
        return false
    }

    C.exec(cmd, C.strlen(cmd), resetNode)
    return true
}

func loadTopologyFromDeviceTree(w  http.ResponseWriter) {

    agentCount := 1
    extenderCount := 1
    var length float32 = 230.0
    var  angleStep = 60.0

    nodes := []map[string]interface{}{}
    edges := []map[string]interface{}{}

    // Get network topology tree
    cmd := C.CString("get_network OneWifiMesh")
    defer C.free(unsafe.Pointer(cmd))

    topologyTree := C.exec(cmd, C.strlen(cmd), nil)
    if topologyTree == nil {
        http.Error(w, "Failed to fetch reset tree", http.StatusInternalServerError)
        return
    }

    topoDeviceTree := C.get_network_tree_by_key(topologyTree, C.CString("Device"))

    // Helper to create STA list with circular layout
    createSTAList := func(deviceX, deviceY float32, radioList []Radio) []map[string]interface{} {
        var staList []map[string]interface{}
        uniqueSTASet := make(map[string]struct{})

        for _, radio := range radioList {
            for _, bss := range radio.BSSList {
                for _, sta := range bss.STAList {
                    if sta.Associated == false || sta.SSID == "" {
                        continue
                    }
                    if bss.HaulType == "Backhaul" && bss.SSID == sta.SSID {
                       continue
                    }
                    staIdentity := sta.MACAddress + "_" + sta.MLDAddr
                    // Ignore duplicate STA entries which associated on another MLD Links
                    if _, exists := uniqueSTASet[staIdentity]; exists {
                        continue
                    }
                    uniqueSTASet[staIdentity] = struct{}{}

                    staList = append(staList, map[string]interface{}{
                        "staMAC":     sta.MACAddress,
                        "clientType": sta.ClientType,
                        "MLDAddr":    sta.MLDAddr,
                        "band":       radio.Band,
                        "ssid":       bss.SSID,
                    })
                }
            }
        }
        return staList
    }

    // Recursive traversal
    var traverse func(deviceNode *C.em_network_node_t, parentX, parentY float32, angle float64, depth int)
    traverse = func(deviceNode *C.em_network_node_t, parentX, parentY float32, angle float64, depth int) {
        if deviceNode == nil {
            return
        }

        // get the device ID
        deviceID := getTreeValue(deviceNode, "ID")

        backhaulTree := C.get_network_tree_by_key(deviceNode, C.CString("Backhaul"))
        if backhaulTree == nil {
            return
        }

        radioList := parseRadioList(getChildByKey(deviceNode, "RadioList"))
        haulTypes := buildHaulTypes(radioList)

        backhaulMacAddr := getTreeValue(backhaulTree, "MACAddress")
        backhaulMediaType := getTreeValue(backhaulTree, "MediaType")

        var deviceName string
        if depth == 0 {
            deviceName = "Controller"
        } else {
            if backhaulMacAddr == "00:00:00:00:00:00" || backhaulMediaType  == "Ethernet" {
                deviceName = fmt.Sprintf("Agent-%d", agentCount)
                agentCount++
            } else {
                deviceName = fmt.Sprintf("Extender-%d", extenderCount)
                extenderCount++
            }
        }

        var x, y float32
        if depth == 0 {
            x, y = 0, 0
        } else {
            theta := angle * (math.Pi / 180)
            var currentLength float32
            if depth == 1 {
                currentLength = length * 0.7
            } else {
                currentLength = length
            }
            x = parentX + float32(currentLength)*float32(math.Cos(theta))
            y = parentY + float32(currentLength)*float32(math.Sin(theta))
        }

        nodes = append(nodes, map[string]interface{}{
            "id":     deviceID,
            "name":   deviceName,
            "haulTypes":  haulTypes,
            "x":      x,
            "y":      y,
            "fixed":  map[string]bool{"x": true, "y": true},
            "STAList": createSTAList(x, y, radioList),
        })

        childList := C.get_network_tree_by_key(backhaulTree, C.CString("Child"))
        if childList == nil {
            return
        }

        angleSpread := float64(childList.num_children-1) * angleStep
        startAngle := angle - angleSpread/2
        for i := 0; i < int(childList.num_children); i++ {
            child := childList.child[i]
            childID := getTreeValue(child, "ID")
            childAngle := startAngle + float64(i)*angleStep

            band := -1
            channel := 0

            // parse the band with extender connected
            band, channel = getBandAndChannelFromRadioTree(getChildByKey(child, "RadioList"))

           edges = append(edges, map[string]interface{}{
                "from":     deviceID,
                "to":       childID,
                "band":     band,
                "channel":  channel,
            })
            traverse(child, x, y, childAngle, depth+1)
        }
    }

    traverse(topoDeviceTree, 0, 0, 0, 0)

    // Send the response to frontend
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "nodes": nodes,
        "edges": edges,
    })
}

func loadTopologyFromStaticJSON(w http.ResponseWriter) {
    var topo TopologyNode
    var length float32 = 230.0
    var  angleStep = 60.0

    // Load from file or memory
	jsonFile := getTestJSONFile()
	file, err := os.Open(jsonFile)
    if err != nil {
        http.Error(w, "Failed to open topology file", http.StatusInternalServerError)
        return
    }
    defer file.Close()

    if err := json.NewDecoder(file).Decode(&topo); err != nil {
        http.Error(w, "Failed to parse topology", http.StatusInternalServerError)
        return
    }

    timerCount++
    // Handle overflow: reset timer
    if timerCount == 4 {
        timerCount = 0
    }

    // Traverse and flatten into a frontend-friendly format
    nodes := []map[string]interface{}{}
    edges := []map[string]interface{}{}
    agentCount := 1
    extenderCount := 1

    // Helper to create STA list with circular layout
    createSTAList := func(deviceX, deviceY float32, radioList []Radio) []map[string]interface{} {
        var staList []map[string]interface{}
        uniqueSTASet := make(map[string]struct{})

        for _, radio := range radioList {
            for _, bss := range radio.BSSList {
                for _, sta := range bss.STAList {
                    if !sta.Associated {
                        continue
                    }
                    if bss.HaulType == "Backhaul" {
                        continue
                    }

                    staIdentity := sta.MACAddress + "_" + sta.MLDAddr
                    // Ignore duplicate STA entries which associated on another MLD Links
                    if _, exists := uniqueSTASet[staIdentity]; exists {
                        continue
                    }
                    uniqueSTASet[staIdentity] = struct{}{}

                    staList = append(staList, map[string]interface{}{
                        "staMAC":     sta.MACAddress,
                        "clientType": sta.ClientType,
                        "MLDAddr":    sta.MLDAddr,
                        "band":       radio.Band,
                        "haulType":   bss.HaulType,
                        "ssid":       bss.SSID,
                    })
                }
            }
        }
        return staList
    }

    var traverse func(device NetworkDevice, parentX, parentY float32, angle float64, depth int)
    traverse = func(device NetworkDevice, parentX, parentY float32, angle float64, depth int) {
        haulTypes := buildHaulTypes(device.RadioList)

        // Compute position
        if depth == 0 {
            device.Name = "Controller"
        } else {
            if device.Backhaul.MACAddress == "00:00:00:00:00:00" ||
              device.Backhaul.MediaType  == "Ethernet" {
                device.Name = fmt.Sprintf("Agent-%d", agentCount)
                agentCount++
            } else {
                device.Name = fmt.Sprintf("Extender-%d", extenderCount)
                extenderCount++
            }
        }

        var x, y float32
        if depth == 0 {
            x, y = 0, 0
        } else {
            theta := angle * (math.Pi / 180)
            var currentLength float32
            if depth == 1 {
                currentLength = length * 0.7
            } else {
                currentLength = length
            }
            x = parentX + float32(currentLength)*float32(math.Cos(theta))
            y = parentY + float32(currentLength)*float32(math.Sin(theta))
        }

        nodes = append(nodes, map[string]interface{}{
            "id"       : device.ID,
            "name"     : device.Name,
            "haulTypes": haulTypes,
            "x"        : x,
            "y"        : y,
            "fixed"    : map[string]bool{"x": true, "y": true},
            "STAList"  : createSTAList(x, y, device.RadioList),
        })

        if device.Backhaul != nil {
            childCount := len(device.Backhaul.Child)
            if childCount > 0 {
                angleSpread := float64(childCount-1) * angleStep
                startAngle := angle - angleSpread/2

                for i, child := range device.Backhaul.Child {
                    childAngle := startAngle + float64(i)*angleStep

                    band := -1
                    channel := 0

                    for _, radio := range child.RadioList {
                        for _, bss := range radio.BSSList {
                            if bss.VapMode == 1 && bss.BSSID != "00:00:00:00:00:00"{
                                band = radio.Band
                                channel = radio.Channel
                                break
                            }
                        }
                        if band != -1 {
                            break
                        }
                    }

                    edges = append(edges, map[string]interface{}{
                        "from": device.ID,
                        "to":   child.ID,
                        "band": band,
                        "channel":  channel,
                    })
                    traverse(child, x, y, childAngle, depth+1)
                }
            }
        }
    }

    traverse(topo.Result.Device, 0, 0, 0, 0)

    // Enable deblug print for debugging
    /*log.Println(" Parsed Topology Nodes:")
    for _, node := range nodes {
        log.Printf("Node: %+v\n", node)
    }

    log.Println("\n\n Parsed Topology Edges:")
    for _, edge := range edges {
        log.Printf("Edge: %+v\n", edge)
    }*/

    // Send response
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]interface{}{
        "nodes": nodes,
        "edges": edges,
    })
}

/* func: parseRadioList()
 * Description:
 * this function Parse the necessary info from Radio node
 * returns: []Radio
 */
func parseRadioList(tree *C.em_network_node_t) []Radio {
    var radios []Radio
    if tree == nil {
        return radios
    }

    for i := 0; i < int(tree.num_children); i++ {
        radio := tree.child[i]
        if radio == nil {
            continue
        }

        bssNode := C.get_network_tree_by_key(radio, C.CString("BSSList"))
        var bssList []BSS
        for j := 0; j < int(bssNode.num_children); j++ {
            bss := bssNode.child[j]
            if bss == nil {
                continue
            }

            staNode := C.get_network_tree_by_key(bss, C.CString("STAList"))
            var staList []STA
            for k := 0; k < int(staNode.num_children); k++ {
                sta := staNode.child[k]
                if sta != nil {
                    staList = append(staList, parseSTA(sta))
                }
            }

            bssList = append(bssList, BSS{
                BSSID:    getTreeValue(bss, "BSSID"),
                MLDAddr:  getTreeValue(bss, "MLDAddr"),
                SSID:     getTreeValue(bss, "SSID"),
                HaulType: getTreeValue(bss, "HaulType"),
                VapMode:  getKeyIntValue(bss, "VapMode"),
                Band:     getKeyIntValue(bss, "Band"),
                VlanId:   getKeyIntValue(bss, "VlanID"),
                STAList:  staList,
            })
        }

        radios = append(radios, Radio{
            Band:               getKeyIntValue(radio, "Band"),
            Channel:            getKeyIntValue(radio, "Channel"),
            IEEE:               getTreeValue(radio, "IEEE"),
            BSSList:            bssList,
        })
    }
    return radios
}

/* func: getBandAndChannelFromRadioTree()
 * Description:
 * this function Parse the RadioList node and get the band info
 * returns: band
 */
func getBandAndChannelFromRadioTree(node *C.em_network_node_t) (int, int) {
    if node == nil {
        return -1, 0
    }

    // Iterate through the radiolist child
    for i := 0; i < int(node.num_children); i++ {
        radio := node.child[i]
        if radio == nil {
            continue
        }

        // BSSList node
        bssListNode := C.get_network_tree_by_key(radio, C.CString("BSSList"))
        for i := 0; i < int(bssListNode.num_children); i++ {
            bss := bssListNode.child[i]
            vapMode := getKeyIntValue(bss, "VapMode")
            if vapMode == 1 && getTreeValue(bss, "BSSID")!= "00:00:00:00:00:00"{
				// return the band if vapMode is set
                return getKeyIntValue(radio, "Band") , getKeyIntValue(radio, "Channel")
            }
        }
    }
    // If no valid connected band found
    return -1, 0
}

/* func: buildHaulTypes()
 * Description:
 * This is a helper function to create a haulTypeMap
 * returns: []HaulTypeVisual
 */
func buildHaulTypes(radioList []Radio) []HaulTypeVisual {
    haulTypeMap := make(map[string]*HaulTypeVisual)

    for _, radio := range radioList {
        for _, bss := range radio.BSSList {
            if bss.HaulType == "" {
                continue
            }

            // Initialize if not already present
            if _, exists := haulTypeMap[bss.HaulType]; !exists {
                haulTypeMap[bss.HaulType] = &HaulTypeVisual{
                    Name:        bss.HaulType,
                    SSID:        bss.SSID,
                    VlanId:      bss.VlanId,
                    BSSList:     []BSS{},
                }
            }

            // Append BSS info with Band
            haulTypeMap[bss.HaulType].BSSList = append(haulTypeMap[bss.HaulType].BSSList, BSS{
                BSSID:     bss.BSSID,
                MLDAddr:   bss.MLDAddr,
                HaulType:  bss.HaulType,
                SSID:      bss.SSID,
                VapMode:   bss.VapMode,
                Band:      radio.Band,
                VlanId:    bss.VlanId,
                IEEE:      radio.IEEE,
            })
        }
    }

    // Convert map to sorted slice
    sortedNames := make([]string, 0, len(haulTypeMap))
    for ht := range haulTypeMap {
        sortedNames = append(sortedNames, ht)
    }
    sort.Strings(sortedNames)

    haulTypes := make([]HaulTypeVisual, 0, len(sortedNames))
    for _, ht := range sortedNames {
        haulTypes = append(haulTypes, *haulTypeMap[ht])
    }

    return haulTypes
}

/* func: getChildByKey()
 * Description:
 * returns the direct child of the node with exactly the given key, so the lookup
 * does not depend on the position of the key or descend into other devices.
 * returns: child node, nil if there is no such child
 */
func getChildByKey(node *C.em_network_node_t, key string) *C.em_network_node_t {
    if node == nil {
        return nil
    }

    for i := 0; i < int(node.num_children); i++ {
        child := node.child[i]
        if child != nil && C.GoString(&child.key[0]) == key {
            return child
        }
    }
    return nil
}

/* func: parseSTA()
 * Description:
 * this function Parse the necessary info from STA node and set the STA struct
 * returns: NA
 */
func parseSTA(node *C.em_network_node_t) STA {
    var associated bool

    if getTreeValue(node, "Associated") == "true" {
        associated = true
    } else {
        associated =  false
    }

    // The controller reports the client type as deviceModel, "unknown" when it is not known
    clientType := getTreeValue(node, "deviceModel")
    if clientType == "unknown" {
        clientType = ""
    }
    if clientType == "" {
        clientType = getTreeValue(node, "ClientType")
    }

    return STA{
        MACAddress: getTreeValue(node, "MACAddress"),
        MLDAddr:    getTreeValue(node, "MLDAddr"),
        ClientType: clientType,
        SSID:       getTreeValue(node, "SSID"),
        Associated: associated,
    }
}

func getTestJSONFile() string {
    files := []string{
        "/nvram/static/example/topology.json",
        "/nvram/static/example/topology1.json",
        "/nvram/static/example/topology2.json",
        "/nvram/static/example/topology3.json",
    }
    index := (timerCount) % len(files)
    return files[index]
}
/* func: isValidMac()
 * Description:
 * Validates whether the given string is a properly formatted MAC address.
 * returns: true for MAC address format, otherwise false.
 */
func isValidMac(mac string) bool {
    // Normalize to lowercase and remove interface name, if present
    mac = strings.Split(mac, " ")[0]

    // MAC format: 6 pairs of hex digits separated by colons
    re := regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
    return re.MatchString(mac)
}

/* func: validateSSID()
 * Description: helper function to validate the ssid name
 * Return: NA
 */
func validateSSID(ssid string) error {
    if ssid == "" {
        return fmt.Errorf("SSID cannot be empty")
    }
    if len(ssid) > 32 {
        return fmt.Errorf("SSID must be 32 characters or fewer")
    }
    if matched, _ := regexp.MatchString(`^[\w\-\. ]+$`, ssid); !matched {
        return fmt.Errorf("SSID contains invalid characters")
    }
    return nil
}

/* func: validatePassPhrase()
 * Description: helper function to validate the passphase
 * Return: NA
 */
func validatePassPhrase(pass string) error {
    if pass == "" {
        return fmt.Errorf("PassPhrase cannot be empty")
    }
    if len(pass) < 8 || len(pass) > 63 {
        return fmt.Errorf("PassPhrase must be 8-63 characters")
    }
    return nil
}

/* func: getPolicyConfiguration()
 * Description: it extracts WiFi policy configurations from the given tree.
 * Returns: Array of wifiPolicyConfig
 */
func getPolicyConfiguration(deviceListTree *C.em_network_node_t) []wifiPolicyConfig {
    var policyConfigs []wifiPolicyConfig

    // iterate through all the available device list
    for i := 0; i < int(deviceListTree.num_children); i++ {
        deviceNode := deviceListTree.child[i]

        // Policy node
        cPolicy := C.CString("Policy")
        defer C.free(unsafe.Pointer(cPolicy))
        policyNode := C.get_network_tree_by_key(deviceNode, cPolicy)
        if(policyNode == nil) {
            return policyConfigs;
        }

        // AP Metrics Reporting Policy
        cAPMetrics := C.CString("AP Metrics Reporting Policy")
        defer C.free(unsafe.Pointer(cAPMetrics))
        apMetric := C.get_network_tree_by_key(policyNode, cAPMetrics)
        if(apMetric == nil) {
            return policyConfigs;
        }

        apMetricRep := APMetricReporting{
            Interval:            getKeyIntValue(apMetric, "Interval"),
            ManagedClientMarker: getTreeValue(apMetric, "Managed Client Marker"),
        }

        // Local Steering Disallowed Policy
        var localDisallowedMACs []string
        cLocalSteering := C.CString("Local Steering Disallowed Policy")
        defer C.free(unsafe.Pointer(cLocalSteering))
        localSteeringNode := C.get_network_tree_by_key(policyNode, cLocalSteering)
        if localSteeringNode != nil {
            cDisallowed := C.CString("Disallowed STA")
            defer C.free(unsafe.Pointer(cDisallowed))
            disallowedNode := C.get_network_tree_by_key(localSteeringNode, cDisallowed)
            localDisallowedMACs = parseMACList(disallowedNode)
        }

        // BTM Steering Disallowed Policy
        var btmDisallowedMACs []string
        cBTMSteering := C.CString("BTM Steering Disallowed Policy")
        defer C.free(unsafe.Pointer(cBTMSteering))
        btmSteeringNode := C.get_network_tree_by_key(policyNode, cBTMSteering)
        if btmSteeringNode != nil {
            cDisallowed := C.CString("Disallowed STA")
            defer C.free(unsafe.Pointer(cDisallowed))
            disallowedNode := C.get_network_tree_by_key(btmSteeringNode, cDisallowed)
            btmDisallowedMACs = parseMACList(disallowedNode)
        }

        // Channel Scan Reporting Policy
        cChannelScan := C.CString("Channel Scan Reporting Policy")
        defer C.free(unsafe.Pointer(cChannelScan))
        channelScanReportingNode := C.get_network_tree_by_key(policyNode, cChannelScan)
        if(channelScanReportingNode == nil) {
            return policyConfigs;
        }

        // Default 802.1Q Settings Policy
        cdot1qSetting := C.CString("Default 802.1Q Settings Policy")
        defer C.free(unsafe.Pointer(cdot1qSetting))
        dot1qSettingNode := C.get_network_tree_by_key(policyNode, cdot1qSetting)
        if(dot1qSettingNode == nil) {
            return policyConfigs;
        }
        dot1qSetting := Default802_1Q_Settings{
            PrimaryVLANID: getKeyIntValue(dot1qSettingNode, "Primary VLAN ID"),
            DefaultPCP:    getKeyIntValue(dot1qSettingNode, "Default PCP"),
        }

        // Unsuccessful Association Policy
        cUnsuccAssoc := C.CString("Unsuccessful Association Policy")
        defer C.free(unsafe.Pointer(cUnsuccAssoc))
        unSuccesfullAssociation := UnsuccessfulAssociation{}
        unsuccAssocNode := C.get_network_tree_by_key(policyNode, cUnsuccAssoc)
        if(unsuccAssocNode != nil) {
            unSuccesfullAssociation.ReportUnsuccessAssoc = getTreeValue(unsuccAssocNode, "Report Unsuccessful Associations") == "true"
            unSuccesfullAssociation.MaxReportingRate = getKeyIntValue(unsuccAssocNode, "Maximum Reporting Rate")
		}

        // Backhaul BSS Config Policy
        backhaulBssConfigList := []BackhaulBSSConfig{}
        cBackhaulBssConfig := C.CString("Backhaul BSS Configuration Policy")
        backhaulBssConfigNode := C.get_network_tree_by_key(policyNode, cBackhaulBssConfig)
        C.free(unsafe.Pointer(cBackhaulBssConfig))
        if backhaulBssConfigNode != nil {
            for j := 0; j < int(backhaulBssConfigNode.num_children); j++ {
                child := backhaulBssConfigNode.child[j]
                if child == nil {
                    continue
                }
                bssid := strings.ToUpper(getTreeValue(child, "BSSID"))
                if bssid == "" || bssid == "00:00:00:00:00:00" {
                    continue
                }

                entry := BackhaulBSSConfig{
                    BSSID: bssid,
                    Profile1bSTADisallowed: getTreeValue(child, "Profile-1 bSTA Disallowed") == "true",
                    Profile2bSTADisallowed: getTreeValue(child, "Profile-2 bSTA Disallowed") == "true",
                }
                backhaulBssConfigList = append(backhaulBssConfigList, entry)
            }
        }

        // QoS Management Policy
        cQoS := C.CString("QoS Management Policy")
        defer C.free(unsafe.Pointer(cQoS))
        qosPolicy := QoSManagementPolicy{
			MSCSDisallowedSTAList: []string{},
			SCSDisallowedSTAList:  []string{},
		}
        qosNode := C.get_network_tree_by_key(policyNode, cQoS)
        if qosNode != nil {
			cMSCS := C.CString("MSCS Disallowed STA List")
			defer C.free(unsafe.Pointer(cMSCS))
			mscsNode := C.get_network_tree_by_key(qosNode, cMSCS)
			if mscsNode != nil {
				qosPolicy.MSCSDisallowedSTAList = parseMACList(mscsNode)
			}

            cSCS := C.CString("SCS Disallowed STA List")
			defer C.free(unsafe.Pointer(cSCS))
			scsNode := C.get_network_tree_by_key(qosNode, cSCS)
			if scsNode != nil {
				qosPolicy.SCSDisallowedSTAList = parseMACList(scsNode)
			}
        }

        // Radio Specific Metrics Policy
        var radioMetricsArr []RadioSpecificMetrics
        cRadioMetric := C.CString("Radio Specific Metrics Policy")
        defer C.free(unsafe.Pointer(cRadioMetric))
        cRadioMetricNode := C.get_network_tree_by_key(policyNode, cRadioMetric)
        if (cRadioMetricNode != nil) {
            for j:=0; j <int(cRadioMetricNode.num_children); j++ {
                radioMetricChild := cRadioMetricNode.child[j]
                rm := RadioSpecificMetrics{
                    ID                     : getTreeValue(radioMetricChild, "ID"),
                    STARCPIThreshold       : getKeyIntValue(radioMetricChild, "STA RCPI Threshold"),
                    STARCPIHysteresis      : getKeyIntValue(radioMetricChild, "STA RCPI Hysteresis"),
                    APUtilizationThreshold : getKeyIntValue(radioMetricChild, "AP Utilization Thresold"),
                    STATrafficStats        : getKeyIntValue(radioMetricChild, "STA Traffic Stats"),
                    STALinkMetrics         : getKeyIntValue(radioMetricChild, "STA Link Metrics"),
                    STAStatus              : getKeyIntValue(radioMetricChild, "STA Status"),
                }
                radioMetricsArr = append(radioMetricsArr, rm)
            }
        }

        // Radio Steering Parameters
        var radioSteeringArr []RadioSteeringParameters
        cRadioSteering := C.CString("Radio Steering Parameters")
        defer C.free(unsafe.Pointer(cRadioSteering))
        radioSteeringNode := C.get_network_tree_by_key(policyNode, cRadioSteering)
        if (radioSteeringNode != nil) {
            for j:=0; j <int(radioSteeringNode.num_children); j++ {
                radioSteeringChild := radioSteeringNode.child[j]
                rs := RadioSteeringParameters{
                    ID                   : getTreeValue(radioSteeringChild, "ID"),
                    SteeringPolicy       : getKeyIntValue(radioSteeringChild, "Steering Policy"),
                    UtilizationThreshold : getKeyIntValue(radioSteeringChild, "Utilization Threshold"),
                    RCPIThreshold        : getKeyIntValue(radioSteeringChild, "RCPI Threshold"),
                }
                radioSteeringArr = append(radioSteeringArr, rs)
            }
        }

        config := wifiPolicyConfig{
            ID: getTreeValue(deviceNode, "ID"),
            APMetricReportingPolicy: apMetricRep,
            LocalSteeringDisallowed: localDisallowedMACs,
            BTMSteeringDisallowed: btmDisallowedMACs,
            ReportIndependentChannelScans: getKeyIntValue(channelScanReportingNode, "Report Independent Channel Scans"),
            Default802_1Q_SettingsPolicy: dot1qSetting,
            UnsuccessfulAssocPolicy: unSuccesfullAssociation,
            BackhaulBSSConfigPolicy: backhaulBssConfigList,
            QoSManagementPolicy: qosPolicy,
            RadioSpecificMetricsPolicy: radioMetricsArr,
            RadioSteeringParametersPolicy: radioSteeringArr,
        }
        policyConfigs = append(policyConfigs, config)
    }

    return policyConfigs
}

/* func: updatePolicySettings()
 * Description:
 * this function update the policy settings as per configured value from GUI
 *
 * Returns error for failure or nil for success.
 */
func updatePolicySettings(deviceListTree *C.em_network_node_t, policyConfig wifiPolicyConfig) error {
    for i := 0; i < int(deviceListTree.num_children); i++ {
        deviceNode := deviceListTree.child[i]

        // find the matching device node to update the policy settings
        if(getTreeValue(deviceNode, "ID") != policyConfig.ID) {
            continue
        }

        // Policy node
        cPolicy := C.CString("Policy")
        defer C.free(unsafe.Pointer(cPolicy))
        policyNode := C.get_network_tree_by_key(deviceNode, cPolicy)
        if(policyNode == nil) {
            return fmt.Errorf("policy node not found for device\n", )
        }

        // AP Metrics Reporting Policy
        cAPMetrics := C.CString("AP Metrics Reporting Policy")
        defer C.free(unsafe.Pointer(cAPMetrics))
        apMetric := C.get_network_tree_by_key(policyNode, cAPMetrics)
        if(apMetric != nil) {
            updateNodeInt(apMetric, "Interval", policyConfig.APMetricReportingPolicy.Interval)
            updateNodeValue(apMetric, "Managed Client Marker", policyConfig.APMetricReportingPolicy.ManagedClientMarker)
        }

        // Local Steering Disallowed Policy
        cLocalSteering := C.CString("Local Steering Disallowed Policy")
        defer C.free(unsafe.Pointer(cLocalSteering))
        localSteeringNode := C.get_network_tree_by_key(policyNode, cLocalSteering)
        if localSteeringNode != nil {
            updateNodeArray(localSteeringNode, "Disallowed STA", normalizeMACArrayString(policyConfig.LocalSteeringDisallowed))
        }
        // BTM Steering Disallowed Policy
        cBTMSteering := C.CString("BTM Steering Disallowed Policy")
        defer C.free(unsafe.Pointer(cBTMSteering))
        btmSteeringNode := C.get_network_tree_by_key(policyNode, cBTMSteering)
        if btmSteeringNode != nil {
            updateNodeArray(btmSteeringNode, "Disallowed STA", normalizeMACArrayString(policyConfig.BTMSteeringDisallowed))
        }

        // Channel Scan Reporting Policy
        cChannelScan := C.CString("Channel Scan Reporting Policy")
        defer C.free(unsafe.Pointer(cChannelScan))
        channelScanReportingNode := C.get_network_tree_by_key(policyNode, cChannelScan)
        if(channelScanReportingNode != nil) {
            updateNodeInt(channelScanReportingNode, "Report Independent Channel Scans", policyConfig.ReportIndependentChannelScans)
        }

        // Default 802.1Q Settings Policy
        cdot1qSetting := C.CString("Default 802.1Q Settings Policy")
        defer C.free(unsafe.Pointer(cdot1qSetting))
        dot1qSettingNode := C.get_network_tree_by_key(policyNode, cdot1qSetting)
        if (dot1qSettingNode != nil) {
            updateNodeInt(dot1qSettingNode, "Primary VLAN ID", policyConfig.Default802_1Q_SettingsPolicy.PrimaryVLANID)
            updateNodeInt(dot1qSettingNode, "Default PCP", policyConfig.Default802_1Q_SettingsPolicy.DefaultPCP)
        }

        // "Unsuccessful Association Policy
        cUnsuccAssoc := C.CString("Unsuccessful Association Policy")
        defer C.free(unsafe.Pointer(cUnsuccAssoc))
        unsuccAssocNode := C.get_network_tree_by_key(policyNode, cUnsuccAssoc)
        if unsuccAssocNode != nil {
            updateNodeBool(unsuccAssocNode, "Report Unsuccessful Associations", policyConfig.UnsuccessfulAssocPolicy.ReportUnsuccessAssoc)
            updateNodeInt(unsuccAssocNode, "Maximum Reporting Rate", policyConfig.UnsuccessfulAssocPolicy.MaxReportingRate)
        }

        // Backhaul BSS Configuration Policy
        cBackhaul := C.CString("Backhaul BSS Configuration Policy")
        backhaulNode := C.get_network_tree_by_key(policyNode, cBackhaul)
        C.free(unsafe.Pointer(cBackhaul))
        if backhaulNode != nil {
            for _, entry := range policyConfig.BackhaulBSSConfigPolicy {
                if entry.BSSID == "" || entry.BSSID == "00:00:00:00:00:00" {
                    continue
                }
                reqBSSID := strings.ToUpper(entry.BSSID)
                for j := 0; j < int(backhaulNode.num_children); j++ {
                    child := backhaulNode.child[j]
                    if child == nil {
                        continue
                    }
                    treeBSSID := strings.ToUpper(getTreeValue(child, "BSSID"))
                    if treeBSSID == reqBSSID {
                        updateNodeBool(child,"Profile-1 bSTA Disallowed",entry.Profile1bSTADisallowed)
                        updateNodeBool(child,"Profile-2 bSTA Disallowed",entry.Profile2bSTADisallowed)
                        break
                    }
                }
            }
        }

        // QoS Management Policy
        cQoS := C.CString("QoS Management Policy")
        defer C.free(unsafe.Pointer(cQoS))
        qosNode := C.get_network_tree_by_key(policyNode, cQoS)
        if qosNode != nil {
            // MSCS Disallowed STA List
            cMSCS := C.CString("MSCS Disallowed STA List")
            defer C.free(unsafe.Pointer(cMSCS))
            mscsNode := C.get_network_tree_by_key(qosNode, cMSCS)
            if mscsNode != nil {
                mscsArray := normalizeMACArrayString(policyConfig.QoSManagementPolicy.MSCSDisallowedSTAList)
                updateNodeArray(mscsNode, "MSCS Disallowed STA List", mscsArray)
            }

            // SCS Disallowed STA List
            cSCS := C.CString("SCS Disallowed STA List")
            defer C.free(unsafe.Pointer(cSCS))
            scsNode := C.get_network_tree_by_key(qosNode, cSCS)
            if scsNode != nil {
                scsArray := normalizeMACArrayString(policyConfig.QoSManagementPolicy.SCSDisallowedSTAList)
                updateNodeArray(scsNode, "SCS Disallowed STA List", scsArray)
            }
        }

        // Radio Specific Metrics Policy
        cRadioMetric := C.CString("Radio Specific Metrics Policy")
        defer C.free(unsafe.Pointer(cRadioMetric))
        radioMetricNode := C.get_network_tree_by_key(policyNode, cRadioMetric)
        if radioMetricNode != nil && len(policyConfig.RadioSpecificMetricsPolicy) > 0 {
            updateRadioSpecificMetricPolicy(radioMetricNode, policyConfig.RadioSpecificMetricsPolicy)
        }

        // Radio Steering Parameters
        cRadioSteering := C.CString("Radio Steering Parameters")
        defer C.free(unsafe.Pointer(cRadioSteering))
        radioSteeringNode := C.get_network_tree_by_key(policyNode, cRadioSteering)
        if radioSteeringNode != nil && len(policyConfig.RadioSteeringParametersPolicy) > 0 {
            updateRadioSteeringPolicy(radioSteeringNode, policyConfig.RadioSteeringParametersPolicy)
        }
    }
    return nil
}

/* func: updateDisallowedSTAStruct()
 * Description:
 * this function update disallowed mac list for the policy
 *
 * Returns NA
 */
func updateDisallowedSTAStruct(parent *C.em_network_node_t, key string, macs []string) {
    cKey := C.CString(key)
    defer C.free(unsafe.Pointer(cKey))

    node := C.get_network_tree_by_key(parent, cKey)
    if node == nil {
        log.Printf("Key '%s' not found in tree", key)
        return
    }

    if len(macs) == 0 {
        macs = []string{"00:00:00:00:00:00"}
    }

    current := reconcileChildrenToCount(node, len(macs))

    if current == 0 {
        log.Printf("Disallowed STA node is empty, returning...!\n")
        return;
    }

    for i, m := range macs {
        childNode := node.child[i]
        s := strings.TrimSpace(strings.ToLower(m))
        if s == "" {
            continue
        }
        log.Printf("MAC Address %s to be added for Disallowed STA node\n", s)
        updateNodeValue(childNode, "MAC", s)
    }
}

/* func: updateRadioSpecificMetricPolicy()
 * Description:
 * this function update the configured value for Radio specific metric policy
 *
 * Returns NA
 */
func updateRadioSpecificMetricPolicy(parent *C.em_network_node_t, entries []RadioSpecificMetrics) {
    if parent == nil || len(entries) == 0 {
        return
    }

    reconcileChildrenToCount(parent, len(entries))

    for i, e := range entries {
        childNode := parent.child[i]
        if childNode == nil {
            log.Printf("nil child at index=%d; skipping update", i)
            continue
        }

        updateNodeValue(childNode, "ID", e.ID)
        updateNodeInt(childNode, "STA RCPI Threshold", e.STARCPIThreshold)
        updateNodeInt(childNode, "STA RCPI Hysteresis", e.STARCPIHysteresis)
        updateNodeInt(childNode, "AP Utilization Thresold", e.APUtilizationThreshold)
        updateNodeInt(childNode, "STA Traffic Stats", e.STATrafficStats)
        updateNodeInt(childNode, "STA Link Metrics", e.STALinkMetrics)
        updateNodeInt(childNode, "STA Status", e.STAStatus)
    }
}

/* func: updateRadioSteeringPolicy()
 * Description:
 * this function update the configured value for Radio steering policy
 *
 * Returns NA
 */
func updateRadioSteeringPolicy(parent *C.em_network_node_t, entries []RadioSteeringParameters) {
    if parent == nil || len(entries) == 0 {
        return
    }

   reconcileChildrenToCount(parent, len(entries))

    for i, e := range entries {
        childNode := parent.child[i]
        if childNode == nil {
            log.Printf("nil child at index=%d; skipping update", i)
            continue
        }

        updateNodeValue(childNode, "ID", e.ID)
        updateNodeInt(childNode, "Steering Policy", e.SteeringPolicy)
        updateNodeInt(childNode, "Utilization Threshold", e.UtilizationThreshold)
        updateNodeInt(childNode, "RCPI Threshold", e.RCPIThreshold)
    }
}

/* func: reconcileChildrenToCount()
 * Description:
 * this function ensures parent has exactly newChildCount children.
 * It clones rows from a template and freed extra rows.
 *
 * Returns the final count.
 */
func reconcileChildrenToCount(parent *C.em_network_node_t, newChildCount int) int {
    if parent == nil {
        return 0
    }

    current := int(parent.num_children)

    if current < newChildCount {
        for i := current; i < newChildCount; i++ {
            cloneTree := C.clone_network_tree_for_display(parent, nil, 0xffff, false)
            if cloneTree == nil || cloneTree.num_children == 0 || cloneTree.child[0] == nil {
                log.Printf("clone failed at i=%d; aborting grow..!", i)
                break
            }
            parent.child[i] = cloneTree.child[0]
            parent.num_children++
        }
        current = int(parent.num_children)
    }

    if current > newChildCount {
        for i := current - 1; i >= newChildCount; i-- {
            if parent.child[i] != nil {
                C.free_network_tree(parent.child[i])
                parent.child[i] = nil
            }
            parent.num_children--
        }
        current = int(parent.num_children)
    }

    return current
}

/* func: parseMACList()
 * Description:
 * Parse the array of MAC from policy list
 * returns: array of mac address.
 */
func parseMACList(node *C.em_network_node_t) []string {
    macs := []string{}
    if node == nil {
        return macs
    }

    count := int(node.num_children)
    for i := 0; i < count; i++ {
        elem := node.child[i]
        if elem == nil {
            continue
        }

        mac := C.GoString(&elem.value_str[0])

        if mac != "" && mac != "00:00:00:00:00:00" {
            macs = append(macs, mac)
        }
    }

    return macs
}

/* func: normalizeMACArrayString()
 * Description:
 * Processes a list of MAC addresses by cleaning and standardizing them.
 * returns: A string containing normalized, unique MAC addresses in bracketed comma-separated format.
 */
func normalizeMACArrayString(macs []string) string {
    // Deduplicate + normalize to uppercase
    seen := make(map[string]struct{}, len(macs))

    for _, mac := range macs {
        m := strings.ToUpper(strings.TrimSpace(mac))

        // Skip invalid/default values
        if m == "" || m == "00:00:00:00:00:00" {
            continue
        }

        seen[m] = struct{}{}
    }

    // Convert map keys to slice
    normalized := make([]string, 0, len(seen))
    for k := range seen {
        normalized = append(normalized, k)
    }

    // sort alphabetically
    sort.Strings(normalized)

    return "[" + strings.Join(normalized, ", ") + "]"
}

/* func: applyWifiPolicyConfig()
 * Description:
 * Executes the set pilict on the update policy list
 * returns: true for successfully executed, otherwise false.
 */
func applyWifiPolicyConfig(policyTree *C.em_network_node_t) bool {
    resultKey := C.CString("Result")
    cmd := C.CString("set_policy OneWifiMesh")
    defer C.free(unsafe.Pointer(resultKey))
    defer C.free(unsafe.Pointer(cmd))

    // get the node for Set policy tree
    set_policy_node := C.get_network_tree_by_key(policyTree, resultKey)
    if set_policy_node == nil {
        log.Println("result node not found")
        return false
    }

    //Execute the set_policy command with updated policies
    C.exec(cmd, C.strlen(cmd), set_policy_node)
    return true
}

func getControllerRemoteIP() (string, int, error) {
    var remoteIPcfg RemoteIPConfig
    data, err := os.ReadFile(remoteCtrl_Addr_path)
    if err != nil {
        // fallback if file doesn't exist
        return "", 49153, err
    }

    if err := json.Unmarshal(data, &remoteIPcfg); err != nil {
        return "", 49153, err
    }

    ip := remoteIPcfg.IP
    port := 49153 // default port

    if remoteIPcfg.Port != "" {
        if p, err := strconv.Atoi(remoteIPcfg.Port); err == nil {
            port = p
        }
    }

    return ip, port, nil
}

func getLocalIP() (string, int, error) {
	ctrlPort := 49153
    conn, err := net.Dial("udp", "8.8.8.8:8888")
    if err != nil {
        return "", ctrlPort, err
    }
    defer conn.Close()

    ctrlAddr := conn.LocalAddr().(*net.UDPAddr)

    return ctrlAddr.IP.String(), ctrlPort, nil
}

/* func: applyNetworkNameConfig()
 * Description:
 * Executes the set ssid command on the update NetworkSSIDList with
 * updated ssid and phassphase.
 * returns: true if the reset command was successfully executed, otherwise false.
 */
func applyNetworkNameConfig(ssidTree *C.em_network_node_t) bool {
    networkSSIDKey := C.CString("Result")
    cmd := C.CString("set_ssid OneWifiMesh")
    defer C.free(unsafe.Pointer(networkSSIDKey))
    defer C.free(unsafe.Pointer(cmd))

    ssidNode := C.get_network_tree_by_key(ssidTree, networkSSIDKey)
    if ssidNode == nil {
        log.Println("NetworkSSIDList node not found")
        return false
    }

    C.exec(cmd, C.strlen(cmd), ssidNode)
    return true
}

/* func: getChannelCapabilityFromTree()
 * Description:
 * Get the support channels from the tree
 * returns: struct of supported channels with respect to class.
 */
func getChannelCapabilityFromTree(tree *C.em_network_node_t) map[int][]classChannelMap {

	isDuplicateEntries := false
	capabilityMap := make(map[int][]classChannelMap)

	if tree == nil || tree.num_children == 0 {
		return capabilityMap
	}

    //Prepare and free C strings once (avoid per-iteration allocations).
    radioListKey := C.CString("RadioList")
    capabilityKey := C.CString("ChannelCapability")
    nonOperableKey := C.CString("NonOperable")
    channelListKey := C.CString("ChannelList")
    defer func() {
        C.free(unsafe.Pointer(radioListKey))
        C.free(unsafe.Pointer(capabilityKey))
        C.free(unsafe.Pointer(nonOperableKey))
        C.free(unsafe.Pointer(channelListKey))
    }()

    for i := 0; i < int(tree.num_children); i++ {
        item := tree.child[i]
        if item == nil {
            continue
        }

        radioListNode := C.get_network_tree_by_key(item, radioListKey)
        if radioListNode == nil || radioListNode.num_children == 0 {
            continue
        }

        //loop through all the radios
        for r := 0; r < int(radioListNode.num_children); r++ {
            radio := radioListNode.child[r]
            if radio == nil {
                continue
            }
            capabilityNode := C.get_network_tree_by_key(radio, capabilityKey)
            if capabilityNode == nil || capabilityNode.num_children == 0 {
                continue
            }

            // loop through the node and parse the necessary data
            for j := 0; j < int(capabilityNode.num_children); j++ {
                capabilityChild := capabilityNode.child[j]
                bandVal := getKeyIntValue(capabilityChild, "Band")
                classVal := getKeyIntValue(capabilityChild, "Class")
                existing := capabilityMap[bandVal]
                for _, cap := range existing {
                    if cap.class == classVal {
                        isDuplicateEntries = true
                        break
                    }
                }

                if isDuplicateEntries {
                    continue
                }
                nonOperableNode := C.get_network_tree_by_key(capabilityChild, nonOperableKey)

                var nonOperable []int
                if nonOperableNode != nil {
                    for k := 0; k < int(nonOperableNode.num_children); k++ {
                        nonOperable = append(nonOperable, int(nonOperableNode.child[k].value_int))
                    }
                }

                channelListNode := C.get_network_tree_by_key(capabilityChild, channelListKey)

                var channelList []int
                if channelListNode != nil {
                    for k := 0; k < int(channelListNode.num_children); k++ {
                        ch := int(channelListNode.child[k].value_int)
                        if contains(nonOperable, ch) {
                            continue
                        }
                        channelList = append(channelList, int(channelListNode.child[k].value_int))
                    }
                }

                capability := classChannelMap{
                    class:       classVal,
                    channelList: channelList,
                }
                capabilityMap[bandVal] = append(capabilityMap[bandVal], capability)
            }
        }
    }
    return capabilityMap
}

/* func: getConfiguredChannels()
 * Description:
 * It parse the current channel tree and get the list of current
 * channels with respect to class and band
 * returns: array of channelConfig
 */
func getConfiguredChannels(tree *C.em_network_node_t) []WifiChannelConfig {
    var result []WifiChannelConfig

    // Get the AnticipatedChannelPreference
    keyACP := C.CString("AnticipatedChannelPreference")
    defer C.free(unsafe.Pointer(keyACP))
	configuredChannelPrefNode := C.get_network_tree_by_key(tree, keyACP)
    if configuredChannelPrefNode == nil {
		log.Printf("Failed to get previous channel configuration")
        return result
	}

    // Get the DeviceList
    keyDeviceList := C.CString("DeviceList")
    defer C.free(unsafe.Pointer(keyDeviceList))
    deviceListNode := C.get_network_tree_by_key(tree, keyDeviceList)
    if deviceListNode == nil {
        log.Printf("Failed to get previous channel configuration")
        return result
    }

    // ---------- Build GLOBAL entry ----------
    {
        var globalCfgs []channelConfig
        // Iterate through the global AnticipatedChannelPreference
        for idx := 0; idx < int(configuredChannelPrefNode.num_children); idx++ {
            var bandIndex int
            cfgNode := configuredChannelPrefNode.child[idx]
            if cfgNode == nil {
               continue
            }

            if idx == 2 {
                // bandIndex of 6Ghz is 3
                bandIndex = idx + 1
            } else {
                bandIndex = idx
            }

            // Read Class
            ConfigClass := getKeyIntValue(cfgNode, "Class")

            // Read ChannelList
            chListKey := C.CString("ChannelList")
            chListNode := C.get_network_tree_by_key(cfgNode, chListKey)
            C.free(unsafe.Pointer(chListKey))

            var configChannels []int
            if chListNode != nil {
                for k := 0; k < int(chListNode.num_children); k++ {
                    configChannels = append(configChannels, int(chListNode.child[k].value_int))
                }
            }

            // Read ChannelPrefList
            prefListKey := C.CString("ChannelPrefList")
            prefListNode := C.get_network_tree_by_key(cfgNode, prefListKey)
            C.free(unsafe.Pointer(prefListKey))

            var configChannelsPref []int
            if prefListNode != nil {
                for k := 0; k < int(prefListNode.num_children); k++ {
                    configChannelsPref = append(configChannelsPref, int(prefListNode.child[k].value_int))
                }
            }

            // RadioID left empty for global.
            globalCfgs = append(globalCfgs, channelConfig{
                RadioID:     "",
                RadioIndex:  bandIndex,
                Class:       ConfigClass,
                Channels:    configChannels,
                Preferences: configChannelsPref,
            })
        }

        result = append(result, WifiChannelConfig{
            DeviceID:       "FF:FF:FF:FF:FF:FF", // GLOBAL sentinel
            SupportedClass: nil,                 // can be filled from capability later
            SelectedConfig: globalCfgs,
        })
    }

    // ---------- Build per-device entries ----------
    for i := 0; i < int(deviceListNode.num_children); i++ {
        deviceNode := deviceListNode.child[i]
        if deviceNode == nil {
            continue
        }

        deviceID := getTreeValue(deviceNode, "ID")

        keyRadioList := C.CString("RadioList")
        defer C.free(unsafe.Pointer(keyRadioList))
        RadioListNode := C.get_network_tree_by_key(deviceNode, keyRadioList)
        if RadioListNode == nil || int(RadioListNode.num_children) == 0 {
            log.Printf("Radio List is empty for device %s. moving to next device\n", deviceID)
            continue
        }

        // Build per-device selected configs
        var cfgs []channelConfig
        for j := 0; j < int(RadioListNode.num_children); j++ {
            radioNode := RadioListNode.child[j]
            if radioNode == nil {
                continue
            }

            radioID := getTreeValue(radioNode, "ID")
            bandIndex := getKeyIntValue(radioNode, "Band")

            // Keep empty config item to reflect that radio exists
            cfgs = append(cfgs, channelConfig{
                RadioID:     radioID,
                RadioIndex:  bandIndex,
                Class:       0,
                Channels:    nil,
                Preferences: nil,
            })

            //configuredChannel := configuredChannelPrefNode.child[anticipatedChannelIndex]
            radioChannelNode := C.get_network_tree_by_key(radioNode, keyACP)
            if radioChannelNode == nil {
                continue
            }

            for idx := 0; idx < int(radioChannelNode.num_children); idx++ {
                cfgNode := radioChannelNode.child[idx]
                if cfgNode == nil {
                    continue
                }

                // Read Class
                ConfigClass := getKeyIntValue(cfgNode, "Class")

                // Read ChannelList
                chListKey := C.CString("ChannelList")
                chListNode := C.get_network_tree_by_key(cfgNode, chListKey)
                C.free(unsafe.Pointer(chListKey))

                var configChannels []int
                if chListNode != nil {
                    for k := 0; k < int(chListNode.num_children); k++ {
                        configChannels = append(configChannels, int(chListNode.child[k].value_int))
                    }
                }

                // Read ChannelPrefList
                prefListKey := C.CString("ChannelPrefList")
                prefListNode := C.get_network_tree_by_key(cfgNode, prefListKey)
                C.free(unsafe.Pointer(prefListKey))

                var configChannelsPref []int
                if prefListNode != nil {
                    for k := 0; k < int(prefListNode.num_children); k++ {
                        configChannelsPref = append(configChannelsPref, int(prefListNode.child[k].value_int))
                    }
                }

            cfgs  = append(cfgs , channelConfig{
                RadioID: radioID,
                RadioIndex: bandIndex,
                Class:      ConfigClass,
                Channels:   configChannels,
                Preferences: configChannelsPref,
            })
        }
    }

        result = append(result, WifiChannelConfig{
            DeviceID:       deviceID,
            SupportedClass: nil, //will be filled from channel capbility later
            SelectedConfig: cfgs,
        })
    }

    return result
}

/* func: updateAnticipatedChannelPreference()
 * Description:
 * update the AnticipatedChannelPreference in tree
 * returns: updated device tree for set channel
 */
func updateAnticipatedChannelPreference(tree *C.em_network_node_t, updatedChannelArray []channelConfig) error {
    if tree == nil {
        return fmt.Errorf("updateAnticipatedChannelPreference: nil root tree")
    }

    if len(updatedChannelArray) == 0 {
        return fmt.Errorf("updateAnticipatedChannelPreference: updated channel array is nil")
    }

    // --------- C keys ----------
    keyACP              := C.CString("AnticipatedChannelPreference")
    keyClass            := C.CString("Class")
    keyChannelList      := C.CString("ChannelList")
    keyChannelPrefList  := C.CString("ChannelPrefList")
    keyDeviceList       := C.CString("DeviceList")
    keyRadioList        := C.CString("RadioList")

    // Free at the end of the function
    defer func() {
        C.free(unsafe.Pointer(keyACP))
        C.free(unsafe.Pointer(keyClass))
        C.free(unsafe.Pointer(keyChannelList))
        C.free(unsafe.Pointer(keyChannelPrefList))
        C.free(unsafe.Pointer(keyDeviceList))
        C.free(unsafe.Pointer(keyRadioList))
    }()

    channelPrefTree := C.get_network_tree_by_key(tree, keyACP)
    if channelPrefTree == nil {
        return fmt.Errorf("updateAnticipatedChannelPreference: missing 'AnticipatedChannelPreference' node")
    }

    for _, cfg := range updatedChannelArray {
        if IsAllFF(cfg.DeviceID) {
            // update global config
            channelPrefNode := channelPrefTree.child[cfg.RadioIndex]
            classNode := C.get_network_tree_by_key(channelPrefNode, keyClass)
            if classNode != nil {
                classNode.value_int = C.uint(cfg.Class)
            }
            channelListNode := C.get_network_tree_by_key(channelPrefNode, keyChannelList)
            C.set_node_type(channelListNode, C.em_network_node_data_type_array_num)
            channelListNode.num_children = 0
            C.set_node_array_value(channelListNode, C.CString(mapchannelsToSlice(cfg.Channels)))

            //update channel preference list
            channelPrefListNode := C.get_network_tree_by_key(channelPrefNode, keyChannelPrefList)
            if channelPrefListNode != nil {
               C.set_node_type(channelPrefListNode, C.em_network_node_data_type_array_num)
               channelPrefListNode.num_children = 0
               C.set_node_array_value(channelPrefListNode, C.CString(mapchannelsToSlice(cfg.Preferences)))
           }
        } else {
            // update for specific radio
            isRadioIdFound := false
            deviceListNode := C.get_network_tree_by_key(tree, keyDeviceList)
            if deviceListNode == nil {
                return fmt.Errorf("updateAnticipatedChannelPreference: Failed to get the device list\n")
            }

            for i := 0; i < int(deviceListNode.num_children); i++ {
                deviceNode := deviceListNode.child[i]
                if deviceNode == nil {
                    return fmt.Errorf("updateAnticipatedChannelPreference: Failed to parse device list\n")
                }

                deviceID := getTreeValue(deviceNode, "ID")

                if deviceID == cfg.DeviceID {
                    RadioListNode := C.get_network_tree_by_key(deviceNode, keyRadioList)
                    if RadioListNode == nil || int(RadioListNode.num_children) == 0 {
                        log.Printf("Radio List is empty for device %s\n", deviceID)
                        return fmt.Errorf("updateAnticipatedChannelPreference: Failed to parse Radio list\n")
                    }
                    for j := 0; j < int(RadioListNode.num_children); j++ {
                        radioNode := RadioListNode.child[j]
                        if radioNode == nil {
                            return fmt.Errorf("updateAnticipatedChannelPreference: Failed to parse Radio ID\n")
                        }
                        radioID := getTreeValue(radioNode, "ID")
                        if radioID == cfg.RadioID {
                            isRadioIdFound = true
                            log.Printf("Updating the channel config for RUID %s\n", cfg.RadioID)
                            radioChannelNode := C.get_network_tree_by_key(radioNode, keyACP)
                            if radioChannelNode == nil {
                                return fmt.Errorf("updateAnticipatedChannelPreference: Failed to parse updateAnticipatedChannelPreference for Radio ID %s\n", cfg.RadioID)
                            }
                            if (radioChannelNode.num_children < 1) {
                                cloneTree := C.clone_network_tree_for_display(channelPrefTree, nil, 0xffff, false)
                                if cloneTree == nil || cloneTree.num_children == 0 || cloneTree.child[0] == nil {
                                    log.Printf("clone failed at i=%d; aborting grow..!", i)
                                    return fmt.Errorf("updateAnticipatedChannelPreference: clone failed for Radio ID %s\n", cfg.RadioID)
                                }
                                radioChannelNode.child[0] = cloneTree.child[cfg.RadioIndex]
                                radioChannelNode.num_children = 1
							}
							channelPrefNode := radioChannelNode.child[0]
							classNode := C.get_network_tree_by_key(channelPrefNode, keyClass)
							if classNode != nil {
							    classNode.value_int = C.uint(cfg.Class)
                            }
                            channelListNode := C.get_network_tree_by_key(channelPrefNode, keyChannelList)
                            C.set_node_type(channelListNode, C.em_network_node_data_type_array_num)
                            channelListNode.num_children = 0
                            C.set_node_array_value(channelListNode, C.CString(mapchannelsToSlice(cfg.Channels)))

                            //update channel preference list
                            channelPrefListNode := C.get_network_tree_by_key(channelPrefNode, keyChannelPrefList)
                            if channelPrefListNode != nil {
                                C.set_node_type(channelPrefListNode, C.em_network_node_data_type_array_num)
                                channelPrefListNode.num_children = 0
                                C.set_node_array_value(channelPrefListNode, C.CString(mapchannelsToSlice(cfg.Preferences)))
                            }
                            break
                        }
                    }
                }
                if isRadioIdFound == true {
                    //Radio id is found hence breaking the loop for devic id.
                    break
                }
            }
        }
    }
    return nil
}

/* func: applyChannelConfig()
 * Description:
 * Executes the set ssid set_channel on the update channel list
 * returns: true for successfully executed, otherwise false.
 */
func applyChannelConfig(ssidTree *C.em_network_node_t) bool {
    resultKey := C.CString("Result")
    cmd := C.CString("set_channel OneWifiMesh")
    defer C.free(unsafe.Pointer(resultKey))
    defer C.free(unsafe.Pointer(cmd))

    // get the node for Set channel tree
    set_channel_node := C.get_network_tree_by_key(ssidTree, resultKey)
    if set_channel_node == nil {
        log.Println("result node not found")
        return false
    }

    //Execute the set_channel command with updated chanelList
    C.exec(cmd, C.strlen(cmd), set_channel_node)
    return true
}

/* func: filterDeviceSelectionByBand()
 * Description:
 * get the previously selected channel config
 * returns: array of selected channels with respect to class.
 */
func filterDeviceSelectionByBand(dev WifiChannelConfig, band int) []channelConfig {
    out := make([]channelConfig, 0, len(dev.SelectedConfig))
    for _, cfg := range dev.SelectedConfig {
        if cfg.RadioIndex == band {
            out = append(out, cfg)
        }
    }
    return out
}

/* func: mapchannelsToSlice()
 * Description:
 * Convert the channelmap to string
 * returns: channel list array in string format
 */
func mapchannelsToSlice(channels []int) string {
    if len(channels) == 0 {
        return "[]"
    }
    strKeys := make([]string, len(channels))
    for i, val := range channels {
        strKeys[i] = strconv.Itoa(val)
    }
    return "[" + strings.Join(strKeys, ", ") + "]"
}

/* func: IsAllFF()
 * Description:
 * check if mac address is FF:FF:FF:FF:FF:FF
 * returns: true if mac is all ff else flase
 */
func IsAllFF(mac string) bool {
    hex := nonHex.ReplaceAllString(strings.TrimSpace(mac), "")
    if len(hex) != 10 && len(hex) != 12 {
        return false
    }
    for _, ch := range hex {
        if ch != 'F' && ch != 'f' {
            return false
        }
    }
    return true
}
/* func: dumpNetNode()
 * Description:
 * Print the tree for debug purpose
 * returns: NA.
 */
 func dumpNetNode(tree *C.em_network_node_t) {
    log.Printf("\t%s", C.GoString(&tree.key[0]))

    nodeType := C.get_node_type(tree)

    if nodeType == C.em_network_node_data_type_array_obj || nodeType == C.em_network_node_data_type_array_num ||
        nodeType == C.em_network_node_data_type_array_str {
        for i := 0; i < int(tree.num_children); i++ {
            dumpNetNode(tree.child[i])
        }
    } else if nodeType == C.em_network_node_data_type_obj {
        for i := 0; i < int(tree.num_children); i++ {
            dumpNetNode(tree.child[i])
        }
    } else if nodeType == C.em_network_node_data_type_string {
        log.Printf("\t%s", C.GoString(&tree.value_str[0]))
    } else if nodeType == C.em_network_node_data_type_number {
        log.Printf("\t%d", int(tree.value_int))
    } else if nodeType == C.em_network_node_data_type_false {
        log.Printf("\tfalse")
    } else if nodeType == C.em_network_node_data_type_true {
        log.Printf("\ttrue")
    }
}

// ===== WEBSOCKET HANDLER =====

func websocketHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade error: %v", err)
		return
	}
	// Add read safety/keepalive
	conn.SetReadLimit(1 << 20) // 1 MB
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	conn.SetPongHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		return nil
	})

	// Track connection
	wsMu.Lock()
	wsConnections = append(wsConnections, conn)
	total := len(wsConnections)
	wsMu.Unlock()
	log.Printf("WebSocket client connected. Total: %d", total)

	// Send initial payload
	initialData := map[string]interface{}{
		"type":      "initial",
		"devices":   devices,
		"clients":   clients,
		"topology":  meshTopology,
		"timestamp": time.Now(),
	}
	if err := conn.WriteJSON(initialData); err != nil {
		log.Printf("Error sending initial data: %v", err)
		_ = conn.Close()
		return
	}

	// Writer ping loop (keeps proxies/NAT happy)
	done := make(chan struct{})
	go func(c *websocket.Conn) {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if err := c.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(10*time.Second)); err != nil {
					_ = c.Close()
					return
				}
			case <-done:
				return
			}
		}
	}(conn)

	// Read loop (client may not send; this just detects close/errors)
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			// remove connection
			wsMu.Lock()
			for i, c := range wsConnections {
				if c == conn {
					wsConnections = append(wsConnections[:i], wsConnections[i+1:]...)
					break
				}
			}
			total = len(wsConnections)
			wsMu.Unlock()
			close(done)
			_ = conn.Close()
			log.Printf("WebSocket client disconnected. Total: %d", total)
			return
		}
	}
}

// ===== BACKGROUND TASKS =====

func startMetricsUpdater() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		updateDeviceMetrics()
		updateClientMetrics()
                updatePerformanceHistory()
		broadcastMessage(map[string]interface{}{
			"type":      "metrics_update",
			"timestamp": time.Now(),
			// Optionally attach metrics payload here
		})
	}
}

func startWebSocketBroadcaster() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		wsMu.Lock()
		cc := len(wsConnections)
		wsMu.Unlock()
		broadcastMessage(map[string]interface{}{
			"type":              "heartbeat",
			"timestamp":         time.Now(),
			"connected_clients": cc,
		})

	}
}

// ===== WEBSOCKET HELPERS =====

func broadcastDeviceUpdate(device Device) {
	message := map[string]interface{}{
		"type":      "device_update",
		"device":    device,
		"timestamp": time.Now(),
	}
	broadcastMessage(message)
}

func broadcastMessage(message map[string]interface{}) {
	wsMu.Lock()
	defer wsMu.Unlock()

	active := wsConnections[:0]
	for _, conn := range wsConnections {
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := conn.WriteJSON(message); err != nil {
			_ = conn.Close()
			continue
		}
		active = append(active, conn)
	}
	wsConnections = active
}

// ===== UTILITY FUNCTIONS =====

func calculateHealthScore() int {
	onlineDevices := 0
	for _, device := range devices {
		if device.Status == "Online" {
			onlineDevices++
		}
	}
	if len(devices) == 0 {
		return 0
	}
	return (onlineDevices * 100) / len(devices)
}

func calculatePerformanceMetrics() PerformanceMetrics {
	return PerformanceMetrics{
		AverageThroughput: 847.5,
		AverageLatency:    3.2,
		TotalClients:      len(clients),
	}
}

func updateDeviceMetrics() {
	for i := range devices {
		if devices[i].Status == "Online" {
			devices[i].Metrics.CPUUsage = 20.0 + float64(i)*5.0
			devices[i].Metrics.MemoryUsage = 40.0 + float64(i)*3.0
			devices[i].Metrics.Temperature = 35.0 + float64(i)*2.0
			devices[i].Metrics.LastUpdated = time.Now()
		}
	}
}

func updateClientMetrics() {
	for i := range clients {
		clients[i].ClientMetrics.LastUpdated = time.Now()
		clients[i].LastActivity = time.Now()
	}
}

/* func: getInterfacePrefence()
 * Description:
 * It recursively traverses the provided em_network_node_t tree
 * and extracts all string values representing interface MAC addresses.
 * It supports nested arrays and objects.
 * returns: list of MAC strings.
 */
func getInterfacePrefence(tree *C.em_network_node_t) []string {
    var macList []string

    if tree == nil {
        return macList
    }

    nodeType := C.get_node_type(tree)
    if nodeType == C.em_network_node_data_type_array_obj ||
        nodeType == C.em_network_node_data_type_array_num ||
        nodeType == C.em_network_node_data_type_array_str ||
        nodeType == C.em_network_node_data_type_obj {
        for i := 0; i < int(tree.num_children); i++ {
            childMacs := getInterfacePrefence(tree.child[i])
            macList = append(macList, childMacs...)
        }
    } else if nodeType == C.em_network_node_data_type_string {
        mac := C.GoString(&tree.value_str[0])
        macList = append(macList, mac)
    }

    return macList
}

/* func: getTreeValue()
 * Description: helper function to get value for respective key
 * Return: value of key in String format.
 */
func getTreeValue(tree *C.em_network_node_t, key string) string {
    node := C.get_network_tree_by_key(tree, C.CString(key))
    if node != nil {
        switch C.get_node_type(node) {
        case C.em_network_node_data_type_string:
            return C.GoString(&node.value_str[0])
        case C.em_network_node_data_type_false:
            return "false"
        case C.em_network_node_data_type_true:
            return "true"
        }
    }
    return ""
}

/* func: getKeyIntValue()
 * Description:
 * get the int value from node key
 * returns: int value of node.
 */
func getKeyIntValue(tree *C.em_network_node_t, key string) int {
    node := C.get_network_tree_by_key(tree, C.CString(key))
    if node != nil {
        switch C.get_node_type(node) {
        case C.em_network_node_data_type_number:
            return int(node.value_int)
        }
    }
    return 0
}

/* func: setRemoteIPandPort()
 * Description: helper function to set remote IP and port for ssh connection
 * Return: NA
 */
func setRemoteIPandPort(remoteIP string, remotePort int) error {

    var remoteIPcfg RemoteIPConfig
    // Convert to uint32 in little-endian
	ip := net.ParseIP(remoteIP)
	if ip == nil {
		return fmt.Errorf("invalid IP address: %s", remoteIP)
	}
	ip = ip.To4()
	if ip == nil {
		return fmt.Errorf("not a valid IPv4 address: %s", remoteIP)
	}

	// Validate port
	if remotePort < 1 || remotePort > 65535 {
		return fmt.Errorf("invalid port: %d", remotePort)
	}

	// Convert to uint32 in little-endian
	ipLE := binary.LittleEndian.Uint32(ip)

    C.set_remote_addr(C.uint(ipLE), C.uint(remotePort), C.bool(true))

    // Save to config file
    remoteIPcfg.IP = remoteIP
    remoteIPcfg.Port = fmt.Sprintf("%d", remotePort)
    newData, _ := json.MarshalIndent(remoteIPcfg, "", "  ")
    _ = os.WriteFile(remoteCtrl_Addr_path, newData, 0644)
    return nil
}

// ===== DEFAULT DATA =====

func getDefaultDevices() []Device {
	return []Device{
		{
			MAC:       "AA:BB:CC:00:00:01",
			Role:      "Controller",
			Vendor:    "OpenSync",
			Model:     "EasyMesh-R6-Pro",
			IPAddress: "192.168.1.1",
			Status:    "Online",
			LastSeen:  time.Now(),
			Uptime:    "7d 3h 42m",
			Capabilities: Capability{
				WiFi7Support:   true,
				MaxMeshLinks:   8,
				Firmware:       "v6.2.1-easymesh-r6",
				SerialNumber:   "ESM001R6PRO",
				SupportedBands: []string{"2.4GHz", "5GHz", "6GHz"},
			},
                        Metrics: generateEnhancedDeviceMetrics(30.0),
			SecurityProfile: SecurityProfile{
				ProfileName:    "Enterprise-Grade",
				AuthMethod:     "WPA3-SAE",
				EncryptionType: "AES-256",
				SecurityLevel:  "High",
			},
			Location: Location{
				Building:    "Main House",
				Floor:       "1st Floor",
				Room:        "Network Closet",
				Description: "Primary controller",
				Position3D:  Point3D{X: 0.0, Y: 0.0, Z: 0.8},
			},
		},
		{
			MAC:       "AA:BB:CC:00:00:02",
			Role:      "Agent",
			Vendor:    "Plume",
			Model:     "SuperPod-R6",
			IPAddress: "192.168.1.10",
			Status:    "Online",
			LastSeen:  time.Now(),
			Uptime:    "6d 12h 18m",
			Capabilities: Capability{
				WiFi7Support:   true,
				MaxMeshLinks:   4,
				Firmware:       "v3.1.2-plume-r6",
				SerialNumber:   "PLM002SP6",
				SupportedBands: []string{"5GHz", "6GHz"},
			},
                        Metrics: generateEnhancedDeviceMetrics(25.0),
			SecurityProfile: SecurityProfile{
				ProfileName:    "Consumer-Premium",
				AuthMethod:     "WPA3-SAE",
				EncryptionType: "AES-256",
				SecurityLevel:  "High",
			},
			Location: Location{
				Building:    "Main House",
				Floor:       "1st Floor",
				Room:        "Living Room",
				Description: "Wall-mounted agent",
				Position3D:  Point3D{X: 5.0, Y: 0.0, Z: 1.5},
			},
		},
		{
			MAC:       "AA:BB:CC:00:00:03",
			Role:      "Agent",
			Vendor:    "Google",
			Model:     "Nest Wifi Pro 6E R6",
			IPAddress: "192.168.1.11",
			Status:    "Online",
			LastSeen:  time.Now(),
			Uptime:    "5d 8h 26m",
			Capabilities: Capability{
				WiFi7Support:   false,
				MaxMeshLinks:   6,
				Firmware:       "v1.9.3-nest-r6",
				SerialNumber:   "NST003P6E",
				SupportedBands: []string{"2.4GHz", "5GHz", "6GHz"},
			},
                        Metrics: generateEnhancedDeviceMetrics(33.0),
			SecurityProfile: SecurityProfile{
				ProfileName:    "Standard",
				AuthMethod:     "WPA3-SAE",
				EncryptionType: "AES-256",
				SecurityLevel:  "Medium",
			},
			Location: Location{
				Building:    "Main House",
				Floor:       "2nd Floor",
				Room:        "Master Bedroom",
				Description: "Bedside placement",
				Position3D:  Point3D{X: 8.0, Y: 4.0, Z: 4.2},
			},
		},
	}
}

func getSampleClients() []Client {
	return []Client{
		{
			MAC:            "44:85:00:12:34:56",
			Hostname:       "MacBook Pro M3",
			IPAddress:      "192.168.1.101",
			ConnectedAP:    "AA:BB:CC:00:00:01",
			ConnectedBSSID: "AA:BB:CC:00:00:03",
			ConnectionTime: time.Now().Add(-2 * time.Hour),
			DeviceType:     "laptop",
			Manufacturer:   "Apple Inc.",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -42,
				SNR:         56,
				TxRate:      1201,
				RxRate:      1201,
				Latency:     2.1,
				DataUsage:   10737418240,
				LastUpdated: time.Now(),
                                PacketLoss:  0.02,
                                Retries:     5,
                                LinkQuality: 98,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 2.5, Y: -1.0, Z: 1.2},
				ConnectedAP:       "AA:BB:CC:00:00:01",
				LastUpdate:        time.Now(),
				Accuracy:          3.2,
			},
		},
		{
			MAC:            "8C:85:90:AB:CD:EF",
			Hostname:       "iPhone 15 Pro Max",
			IPAddress:      "192.168.1.102",
			ConnectedAP:    "AA:BB:CC:00:00:02",
			ConnectedBSSID: "AA:BB:CC:00:00:05",
			ConnectionTime: time.Now().Add(-3 * time.Hour),
			DeviceType:     "smartphone",
			Manufacturer:   "Apple Inc.",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -58,
				SNR:         41,
				TxRate:      867,
				RxRate:      867,
				Latency:     8.2,
				DataUsage:   2560000000,
				LastUpdated: time.Now(),
                                PacketLoss:  0.15,
                                Retries:     12,
                                LinkQuality: 85,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 5.2, Y: 0.8, Z: 1.4},
				ConnectedAP:       "AA:BB:CC:00:00:02",
				LastUpdate:        time.Now(),
				Accuracy:          2.8,
			},
		},
		{
			MAC:            "A4:83:E7:23:45:67",
			Hostname:       "Samsung Galaxy S24",
			IPAddress:      "192.168.1.103",
			ConnectedAP:    "AA:BB:CC:00:00:01",
			ConnectedBSSID: "AA:BB:CC:00:00:03",
			ConnectionTime: time.Now().Add(-45 * time.Minute),
			DeviceType:     "smartphone",
			Manufacturer:   "Samsung",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -65,
				SNR:         38,
				TxRate:      600,
				RxRate:      650,
				Latency:     12.5,
				DataUsage:   1500000000,
				LastUpdated: time.Now(),
				PacketLoss:  0.45,
				Retries:     18,
				LinkQuality: 72,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 3.8, Y: -0.5, Z: 1.3},
				ConnectedAP:       "AA:BB:CC:00:00:01",
				LastUpdate:        time.Now(),
				Accuracy:          2.5,
			},
		},
		{
			MAC:            "DC:A6:32:67:89:AB",
			Hostname:       "iPad Air",
			IPAddress:      "192.168.1.104",
			ConnectedAP:    "AA:BB:CC:00:00:03",
			ConnectedBSSID: "AA:BB:CC:00:00:07",
			ConnectionTime: time.Now().Add(-5 * time.Hour),
			DeviceType:     "tablet",
			Manufacturer:   "Apple Inc.",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -52,
				SNR:         48,
				TxRate:      866,
				RxRate:      866,
				Latency:     5.3,
				DataUsage:   5200000000,
				LastUpdated: time.Now(),
				PacketLoss:  0.08,
				Retries:     7,
				LinkQuality: 92,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 8.1, Y: 4.2, Z: 4.3},
				ConnectedAP:       "AA:BB:CC:00:00:03",
				LastUpdate:        time.Now(),
				Accuracy:          2.1,
			},
		},
		{
			MAC:            "B8:27:EB:CD:EF:12",
			Hostname:       "Smart TV Living Room",
			IPAddress:      "192.168.1.105",
			ConnectedAP:    "AA:BB:CC:00:00:02",
			ConnectedBSSID: "AA:BB:CC:00:00:05",
			ConnectionTime: time.Now().Add(-24 * time.Hour),
			DeviceType:     "tv",
			Manufacturer:   "Sony",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -73,
				SNR:         32,
				TxRate:      433,
				RxRate:      433,
				Latency:     22.8,
				DataUsage:   8900000000,
				LastUpdated: time.Now(),
				PacketLoss:  1.25,
				Retries:     35,
				LinkQuality: 58,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 5.5, Y: 0.0, Z: 1.2},
				ConnectedAP:       "AA:BB:CC:00:00:02",
				LastUpdate:        time.Now(),
				Accuracy:          3.8,
			},
		},
		{
			MAC:            "E0:D5:5E:AB:CD:34",
			Hostname:       "Dell XPS 15",
			IPAddress:      "192.168.1.106",
			ConnectedAP:    "AA:BB:CC:00:00:01",
			ConnectedBSSID: "AA:BB:CC:00:00:03",
			ConnectionTime: time.Now().Add(-6 * time.Hour),
			DeviceType:     "laptop",
			Manufacturer:   "Dell",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -48,
				SNR:         52,
				TxRate:      1147,
				RxRate:      1147,
				Latency:     3.2,
				DataUsage:   15600000000,
				LastUpdated: time.Now(),
				PacketLoss:  0.03,
				Retries:     4,
				LinkQuality: 96,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 1.8, Y: -1.5, Z: 0.9},
				ConnectedAP:       "AA:BB:CC:00:00:01",
				LastUpdate:        time.Now(),
				Accuracy:          2.9,
			},
		},
		{
			MAC:            "F4:F5:D8:12:34:56",
			Hostname:       "Nest Camera Garage",
			IPAddress:      "192.168.1.107",
			ConnectedAP:    "AA:BB:CC:00:00:02",
			ConnectedBSSID: "AA:BB:CC:00:00:05",
			ConnectionTime: time.Now().Add(-48 * time.Hour),
			DeviceType:     "camera",
			Manufacturer:   "Google",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -68,
				SNR:         35,
				TxRate:      200,
				RxRate:      250,
				Latency:     18.5,
				DataUsage:   25000000000,
				LastUpdated: time.Now(),
				PacketLoss:  0.75,
				Retries:     28,
				LinkQuality: 65,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 6.2, Y: 1.5, Z: 2.1},
				ConnectedAP:       "AA:BB:CC:00:00:02",
				LastUpdate:        time.Now(),
				Accuracy:          4.2,
			},
		},
		{
			MAC:            "AC:BC:32:78:90:AB",
			Hostname:       "Amazon Echo Studio",
			IPAddress:      "192.168.1.108",
			ConnectedAP:    "AA:BB:CC:00:00:03",
			ConnectedBSSID: "AA:BB:CC:00:00:07",
			ConnectionTime: time.Now().Add(-12 * time.Hour),
			DeviceType:     "speaker",
			Manufacturer:   "Amazon",
			LastActivity:   time.Now(),
			ClientMetrics: ClientMetrics{
				RSSI:        -55,
				SNR:         45,
				TxRate:      520,
				RxRate:      520,
				Latency:     7.8,
				DataUsage:   890000000,
				LastUpdated: time.Now(),
				PacketLoss:  0.12,
				Retries:     9,
				LinkQuality: 88,
			},
			Location: ClientLocation{
				EstimatedPosition: Point3D{X: 8.5, Y: 4.5, Z: 4.1},
				ConnectedAP:       "AA:BB:CC:00:00:03",
				LastUpdate:        time.Now(),
				Accuracy:          2.3,
			},
		},
	}
}

func getDefaultSystemConfig() SystemConfig {
	return SystemConfig{
		ControllerSettings: ControllerSettings{
			AutoOptimization:   true,
			ChannelPlanning:    true,
			PowerManagement:    true,
			FirmwareManagement: true,
		},
		SecuritySettings: SecuritySettings{
			IntrusionDetection: true,
			AccessControl:      true,
			ThreatProtection:   true,
			AllowedMACs:        []string{},
			BlockedMACs:        []string{},
		},
	}
}

func generateMeshTopology() {
	meshTopology = MeshTopology{
		MeshID:        "EasyMesh-R6-Network-001",
		ControllerMAC: "AA:BB:CC:00:00:01",
		Nodes:         len(devices),
		Protocol:      "IEEE 1905.1 + Multi-AP R6",
		Version:       "R6",
		Performance:   calculatePerformanceMetrics(),
		LastUpdated:   time.Now(),
	}
}

// ===== PERFORMANCE TRACKING INITIALIZATION =====

func initPerformanceTracking() {
	performanceHistory = make(map[string]*DevicePerformanceHistory)
	metricsHistory = make([]TimeSeriesMetric, 0, maxHistoryPoints)
	
	// Initialize history for each device with enhanced historical data
	baseLoads := map[string]float64{
		"AA:BB:CC:00:00:01": 30.0, // Controller
		"AA:BB:CC:00:00:02": 25.0, // Agent 1
		"AA:BB:CC:00:00:03": 33.0, // Agent 2
	}
	
	for _, device := range devices {
		baseLoad := baseLoads[device.MAC]
		if baseLoad == 0 {
			baseLoad = 30.0
		}
		
		// Generate initial enhanced historical metrics (50 data points)
		initialMetrics := generateEnhancedHistoricalMetrics(50, baseLoad)
		
		performanceHistory[device.MAC] = &DevicePerformanceHistory{
			DeviceMAC:   device.MAC,
			DeviceName:  device.Model,
			Clients:     []ClientPerformanceData{},
			Metrics:     initialMetrics,
			Alarms:      []PerformanceAlarm{},
			LastUpdated: time.Now(),
		}
	}
	
	log.Printf("Performance tracking initialized for %d devices with enhanced historical data", len(devices))
}

// ===== PERFORMANCE TRACKING HANDLERS =====

func getAllDevicesPerformanceHandler(w http.ResponseWriter, r *http.Request) {
	performanceMutex.RLock()
	defer performanceMutex.RUnlock()
	
	result := make([]map[string]interface{}, 0)
	
	for _, device := range devices {
		history, exists := performanceHistory[device.MAC]
		if !exists {
			continue
		}
		
		// Get clients for this device
		deviceClients := getClientsForDevice(device.MAC)
		
		result = append(result, map[string]interface{}{
			"device_mac":    device.MAC,
			"device_name":   device.Model,
			"device_role":   device.Role,
			"device_status": device.Status,
			"client_count":  len(deviceClients),
			"metrics":       device.Metrics,
			"alarms":        history.Alarms,
			"last_updated":  history.LastUpdated,
		})
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"devices":   result,
		"timestamp": time.Now(),
	})
}

func getDevicePerformanceHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	mac := vars["mac"]
	
	performanceMutex.RLock()
	history, exists := performanceHistory[mac]
	performanceMutex.RUnlock()
	
	if !exists {
		http.Error(w, "Device not found", http.StatusNotFound)
		return
	}
	
	// Find the device
	var device *Device
	for i := range devices {
		if devices[i].MAC == mac {
			device = &devices[i]
			break
		}
	}
	
	if device == nil {
		http.Error(w, "Device not found", http.StatusNotFound)
		return
	}
	
	// Get clients for this device
	deviceClients := getClientsForDevice(mac)
	clientsData := make([]ClientPerformanceData, 0)
	
	for _, client := range deviceClients {
		clientsData = append(clientsData, ClientPerformanceData{
			MAC:          client.MAC,
			Hostname:     client.Hostname,
			DeviceType:   client.DeviceType,
			CurrentMetrics: ClientLinkMetrics{
				RSSI:          client.ClientMetrics.RSSI,
				SNR:           client.ClientMetrics.SNR,
				TxRate:        client.ClientMetrics.TxRate,
				RxRate:        client.ClientMetrics.RxRate,
				Latency:       client.ClientMetrics.Latency,
				PacketLoss:    client.ClientMetrics.PacketLoss,
				Retries:       client.ClientMetrics.Retries,
				LinkQuality:   client.ClientMetrics.LinkQuality,
				DataRate:      float64(client.ClientMetrics.TxRate + client.ClientMetrics.RxRate) / 2.0,
				SignalQuality: calculateSignalQuality(client.ClientMetrics.RSSI),
				Timestamp:     time.Now(),
			},
			History:          generateClientHistoricalMetrics(client.MAC, 50),
			Alarms:           getClientAlarms(client.MAC),
			ConnectionHealth: calculateConnectionHealth(client.ClientMetrics),
			LastUpdated:      time.Now(),
		})
	}
	
	// Generate historical metrics if not present
	deviceHistoricalMetrics := history.Metrics
	if len(deviceHistoricalMetrics) == 0 {
		deviceHistoricalMetrics = generateHistoricalMetrics(50)
	}
	
	response := map[string]interface{}{
		"device": map[string]interface{}{
			"mac":     device.MAC,
			"name":    device.Model,
			"role":    device.Role,
			"status":  device.Status,
			"metrics": device.Metrics,
		},
		"clients":      clientsData,
		"metrics":      deviceHistoricalMetrics,
		"alarms":       history.Alarms,
		"last_updated": history.LastUpdated,
		"timestamp":    time.Now(),
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func getDeviceClientsPerformanceHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	deviceMAC := vars["mac"]
	
	// Find the device
	var device *Device
	for i := range devices {
		if devices[i].MAC == deviceMAC {
			device = &devices[i]
			break
		}
	}
	
	if device == nil {
		http.Error(w, "Device not found", http.StatusNotFound)
		return
	}
	
	// Get clients for this device
	deviceClients := getClientsForDevice(deviceMAC)
	clientsData := make([]ClientPerformanceData, 0)
	
	for _, client := range deviceClients {
		clientsData = append(clientsData, ClientPerformanceData{
			MAC:          client.MAC,
			Hostname:     client.Hostname,
			DeviceType:   client.DeviceType,
			CurrentMetrics: ClientLinkMetrics{
				RSSI:          client.ClientMetrics.RSSI,
				SNR:           client.ClientMetrics.SNR,
				TxRate:        client.ClientMetrics.TxRate,
				RxRate:        client.ClientMetrics.RxRate,
				Latency:       client.ClientMetrics.Latency,
				PacketLoss:    client.ClientMetrics.PacketLoss,
				Retries:       client.ClientMetrics.Retries,
				LinkQuality:   client.ClientMetrics.LinkQuality,
				DataRate:      float64(client.ClientMetrics.TxRate + client.ClientMetrics.RxRate) / 2.0,
				SignalQuality: calculateSignalQuality(client.ClientMetrics.RSSI),
				Timestamp:     time.Now(),
			},
			History:          generateClientHistoricalMetrics(client.MAC, 50),
			Alarms:           getClientAlarms(client.MAC),
			ConnectionHealth: calculateConnectionHealth(client.ClientMetrics),
			LastUpdated:      time.Now(),
		})
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"device_mac": deviceMAC,
		"clients":    clientsData,
		"timestamp":  time.Now(),
	})
}

func getClientPerformanceHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	clientMAC := vars["mac"]
	
	// Find the client
	var client *Client
	for i := range clients {
		if clients[i].MAC == clientMAC {
			client = &clients[i]
			break
		}
	}
	
	if client == nil {
		http.Error(w, "Client not found", http.StatusNotFound)
		return
	}
	
	response := ClientPerformanceData{
		MAC:          client.MAC,
		Hostname:     client.Hostname,
		DeviceType:   client.DeviceType,
		CurrentMetrics: ClientLinkMetrics{
			RSSI:          client.ClientMetrics.RSSI,
			SNR:           client.ClientMetrics.SNR,
			TxRate:        client.ClientMetrics.TxRate,
			RxRate:        client.ClientMetrics.RxRate,
			Latency:       client.ClientMetrics.Latency,
			PacketLoss:    client.ClientMetrics.PacketLoss,
			Retries:       client.ClientMetrics.Retries,
			LinkQuality:   client.ClientMetrics.LinkQuality,
			DataRate:      float64(client.ClientMetrics.TxRate + client.ClientMetrics.RxRate) / 2.0,
			SignalQuality: calculateSignalQuality(client.ClientMetrics.RSSI),
			Timestamp:     time.Now(),
		},
		History:          generateClientHistoricalMetrics(client.MAC, 50),
		Alarms:           getClientAlarms(client.MAC),
		ConnectionHealth: calculateConnectionHealth(client.ClientMetrics),
		LastUpdated:      time.Now(),
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

func getPerformanceAlarmsHandler(w http.ResponseWriter, r *http.Request) {
	performanceMutex.RLock()
	defer performanceMutex.RUnlock()
	
	allAlarms := make([]interface{}, 0)
	
	// Collect device alarms
	for _, history := range performanceHistory {
		for _, alarm := range history.Alarms {
			allAlarms = append(allAlarms, map[string]interface{}{
				"alarm_type": "device",
				"device_mac": history.DeviceMAC,
				"alarm":      alarm,
			})
		}
	}
	
	// Collect client alarms
	for _, client := range clients {
		clientAlarms := getClientAlarms(client.MAC)
		for _, alarm := range clientAlarms {
			allAlarms = append(allAlarms, map[string]interface{}{
				"alarm_type": "client",
				"client_mac": client.MAC,
				"device_mac": client.ConnectedAP,
				"alarm":      alarm,
			})
		}
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"alarms":    allAlarms,
		"total":     len(allAlarms),
		"timestamp": time.Now(),
	})
}

func acknowledgeAlarmHandler(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	alarmID := vars["id"]
	
	performanceMutex.Lock()
	defer performanceMutex.Unlock()
	
	// Find and acknowledge the alarm
	acknowledged := false
	for _, history := range performanceHistory {
		for i := range history.Alarms {
			if history.Alarms[i].ID == alarmID {
				history.Alarms[i].Acknowledged = true
				acknowledged = true
				break
			}
		}
	}
	
	if !acknowledged {
		http.Error(w, "Alarm not found", http.StatusNotFound)
		return
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":   true,
		"message":   "Alarm acknowledged",
		"alarm_id":  alarmID,
		"timestamp": time.Now(),
	})
}

// ===== HELPER FUNCTIONS FOR PERFORMANCE TRACKING =====

func getClientsForDevice(deviceMAC string) []Client {
	result := make([]Client, 0)
	for _, client := range clients {
		if client.ConnectedAP == deviceMAC {
			result = append(result, client)
		}
	}
	return result
}

func calculateSignalQuality(rssi int) string {
	if rssi >= -50 {
		return "excellent"
	} else if rssi >= -60 {
		return "good"
	} else if rssi >= -70 {
		return "fair"
	}
	return "poor"
}

func calculateConnectionHealth(metrics ClientMetrics) string {
	score := 0
	
	// RSSI scoring
	if metrics.RSSI >= -50 {
		score += 40
	} else if metrics.RSSI >= -60 {
		score += 30
	} else if metrics.RSSI >= -70 {
		score += 20
	} else {
		score += 10
	}
	
	// Latency scoring
	if metrics.Latency < 10 {
		score += 30
	} else if metrics.Latency < 30 {
		score += 20
	} else if metrics.Latency < 50 {
		score += 10
	}
	
	// Packet loss scoring
	if metrics.PacketLoss < 0.1 {
		score += 30
	} else if metrics.PacketLoss < 1.0 {
		score += 20
	} else if metrics.PacketLoss < 5.0 {
		score += 10
	}
	
	if score >= 80 {
		return "excellent"
	} else if score >= 60 {
		return "good"
	} else if score >= 40 {
		return "fair"
	}
	return "poor"
}

func getClientAlarms(clientMAC string) []ClientAlarm {
	alarms := make([]ClientAlarm, 0)
	
	// Find the client
	var client *Client
	for i := range clients {
		if clients[i].MAC == clientMAC {
			client = &clients[i]
			break
		}
	}
	
	if client == nil {
		return alarms
	}
	
	// Check RSSI
	if client.ClientMetrics.RSSI < -70 {
		alarms = append(alarms, ClientAlarm{
			ID:        fmt.Sprintf("rssi-%s-%d", clientMAC, time.Now().Unix()),
			ClientMAC: clientMAC,
			Severity:  "warning",
			Type:      "rssi",
			Message:   fmt.Sprintf("Weak signal detected: %d dBm", client.ClientMetrics.RSSI),
			Value:     float64(client.ClientMetrics.RSSI),
			Threshold: -70,
			Timestamp: time.Now(),
		})
	}
	
	// Check latency
	if client.ClientMetrics.Latency > 50 {
		alarms = append(alarms, ClientAlarm{
			ID:        fmt.Sprintf("latency-%s-%d", clientMAC, time.Now().Unix()),
			ClientMAC: clientMAC,
			Severity:  "warning",
			Type:      "latency",
			Message:   fmt.Sprintf("High latency detected: %.1f ms", client.ClientMetrics.Latency),
			Value:     client.ClientMetrics.Latency,
			Threshold: 50,
			Timestamp: time.Now(),
		})
	}
	
	// Check packet loss
	if client.ClientMetrics.PacketLoss > 1.0 {
		alarms = append(alarms, ClientAlarm{
			ID:        fmt.Sprintf("packetloss-%s-%d", clientMAC, time.Now().Unix()),
			ClientMAC: clientMAC,
			Severity:  "critical",
			Type:      "packet_loss",
			Message:   fmt.Sprintf("High packet loss: %.2f%%", client.ClientMetrics.PacketLoss),
			Value:     client.ClientMetrics.PacketLoss,
			Threshold: 1.0,
			Timestamp: time.Now(),
		})
	}
	
	return alarms
}

func updatePerformanceHistory() {
	performanceMutex.Lock()
	defer performanceMutex.Unlock()
	
	// Update device metrics history
	for _, device := range devices {
		history, exists := performanceHistory[device.MAC]
		if !exists {
			continue
		}
		
		// Add new metric point
		metric := TimeSeriesMetric{
			Timestamp: time.Now(),
			Values: map[string]interface{}{
				"cpu":         device.Metrics.CPUUsage,
				"memory":      device.Metrics.MemoryUsage,
				"temperature": device.Metrics.Temperature,
				"power":       device.Metrics.PowerConsumption,
			},
		}
		
		history.Metrics = append(history.Metrics, metric)
		
		// Keep only last N points
		if len(history.Metrics) > maxHistoryPoints {
			history.Metrics = history.Metrics[len(history.Metrics)-maxHistoryPoints:]
		}
		
		// Check for alarms
		checkDeviceAlarms(device, history)
		
		history.LastUpdated = time.Now()
	}
}

func checkDeviceAlarms(device Device, history *DevicePerformanceHistory) {
	// Check CPU
	if device.Metrics.CPUUsage > 80 {
		alarm := PerformanceAlarm{
			ID:        fmt.Sprintf("cpu-%s-%d", device.MAC, time.Now().Unix()),
			Severity:  "warning",
			Type:      "cpu",
			Message:   fmt.Sprintf("High CPU usage: %.1f%%", device.Metrics.CPUUsage),
			Value:     device.Metrics.CPUUsage,
			Threshold: 80,
			Timestamp: time.Now(),
		}
		history.Alarms = append(history.Alarms, alarm)
	}
	
	// Check Memory
	if device.Metrics.MemoryUsage > 85 {
		alarm := PerformanceAlarm{
			ID:        fmt.Sprintf("memory-%s-%d", device.MAC, time.Now().Unix()),
			Severity:  "warning",
			Type:      "memory",
			Message:   fmt.Sprintf("High memory usage: %.1f%%", device.Metrics.MemoryUsage),
			Value:     device.Metrics.MemoryUsage,
			Threshold: 85,
			Timestamp: time.Now(),
		}
		history.Alarms = append(history.Alarms, alarm)
	}
	
	// Check Temperature
	if device.Metrics.Temperature > 70 {
		alarm := PerformanceAlarm{
			ID:        fmt.Sprintf("temp-%s-%d", device.MAC, time.Now().Unix()),
			Severity:  "critical",
			Type:      "temperature",
			Message:   fmt.Sprintf("High temperature: %.1f°C", device.Metrics.Temperature),
			Value:     device.Metrics.Temperature,
			Threshold: 70,
			Timestamp: time.Now(),
		}
		history.Alarms = append(history.Alarms, alarm)
	}
	
	// Keep only recent alarms (last hour)
	recentAlarms := make([]PerformanceAlarm, 0)
	cutoff := time.Now().Add(-1 * time.Hour)
	for _, alarm := range history.Alarms {
		if alarm.Timestamp.After(cutoff) {
			recentAlarms = append(recentAlarms, alarm)
		}
	}
	history.Alarms = recentAlarms
}

// ===== GENERATE HISTORICAL METRICS FOR DEMO =====

func generateHistoricalMetrics(count int) []TimeSeriesMetric {
	metrics := make([]TimeSeriesMetric, 0, count)
	now := time.Now()
	
	// Generate metrics going back in time
	for i := count - 1; i >= 0; i-- {
		timestamp := now.Add(time.Duration(-i*10) * time.Second)
		
		// Generate varied but realistic data
		cpuBase := 30.0 + float64(i%20) + rand.Float64()*10
		memBase := 45.0 + float64(i%15) + rand.Float64()*8
		tempBase := 40.0 + float64(i%10) + rand.Float64()*5
		
		metrics = append(metrics, TimeSeriesMetric{
			Timestamp: timestamp,
			Values: map[string]interface{}{
				"cpu":         math.Min(cpuBase, 95.0),
				"memory":      math.Min(memBase, 90.0),
				"temperature": math.Min(tempBase, 75.0),
				"power":       18.0 + rand.Float64()*8,
			},
		})
	}
	
	return metrics
}

func generateClientHistoricalMetrics(clientMAC string, count int) []TimeSeriesMetric {
	metrics := make([]TimeSeriesMetric, 0, count)
	now := time.Now()
	
	// Find the client to get base values
	var baseRSSI int = -55
	var baseSNR int = 45
	var baseTxRate int = 800
	var baseLatency float64 = 8.0
	var basePacketLoss float64 = 0.2
	var baseLinkQuality int = 85
	
	for _, client := range clients {
		if client.MAC == clientMAC {
			baseRSSI = client.ClientMetrics.RSSI
			baseSNR = client.ClientMetrics.SNR
			baseTxRate = client.ClientMetrics.TxRate
			baseLatency = client.ClientMetrics.Latency
			basePacketLoss = client.ClientMetrics.PacketLoss
			baseLinkQuality = client.ClientMetrics.LinkQuality
			break
		}
	}
	
	// Generate metrics going back in time
	for i := count - 1; i >= 0; i-- {
		timestamp := now.Add(time.Duration(-i*10) * time.Second)
		
		// Add realistic variations
		rssiVar := int(rand.Float64()*8 - 4)
		snrVar := int(rand.Float64()*6 - 3)
		txRateVar := int(rand.Float64()*200 - 100)
		latencyVar := rand.Float64()*4 - 2
		packetLossVar := rand.Float64()*0.3 - 0.15
		linkQualityVar := int(rand.Float64()*10 - 5)
		
		metrics = append(metrics, TimeSeriesMetric{
			Timestamp: timestamp,
			Values: map[string]interface{}{
				"rssi":         baseRSSI + rssiVar,
				"snr":          baseSNR + snrVar,
				"tx_rate":      math.Max(float64(baseTxRate+txRateVar), 100),
				"rx_rate":      math.Max(float64(baseTxRate+txRateVar), 100),
				"latency":      math.Max(baseLatency+latencyVar, 0.5),
				"packet_loss":  math.Max(basePacketLoss+packetLossVar, 0),
				"link_quality": math.Min(math.Max(float64(baseLinkQuality+linkQualityVar), 40), 100),
			},
		})
	}
	
	return metrics
}

// ===== ENHANCED METRICS GENERATION =====

func generateEnhancedDeviceMetrics(baseLoad float64) DeviceMetrics {
	return DeviceMetrics{
		CPUUsage:         baseLoad + rand.Float64()*15,
		MemoryUsage:      45.0 + rand.Float64()*20,
		Temperature:      40.0 + rand.Float64()*15,
		PowerConsumption: 20.0 + rand.Float64()*8,
		TxBytes:          uint64(rand.Int63n(1000000000000)),
		RxBytes:          uint64(rand.Int63n(1000000000000)),
		TxRate:           100.0 + rand.Float64()*500,
		RxRate:           150.0 + rand.Float64()*600,
		TxPackets:        uint64(rand.Int63n(10000000)),
		RxPackets:        uint64(rand.Int63n(10000000)),
		ErrorRate:        rand.Float64() * 0.5,
		Uptime:           int64(7*24*3600 + rand.Int63n(86400)),
		ActiveClients:    2 + rand.Intn(4),
		ChannelUtil24:    30.0 + rand.Float64()*40,
		ChannelUtil5:     20.0 + rand.Float64()*30,
		LastUpdated:      time.Now(),
	}
}

func generateEnhancedHistoricalMetrics(count int, baseLoad float64) []TimeSeriesMetric {
	metrics := make([]TimeSeriesMetric, 0, count)
	now := time.Now()
	
	for i := count - 1; i >= 0; i-- {
		timestamp := now.Add(time.Duration(-i*10) * time.Second)
		
		cpuBase := baseLoad + float64(i%20) + rand.Float64()*10
		memBase := 45.0 + float64(i%15) + rand.Float64()*8
		tempBase := 40.0 + float64(i%10) + rand.Float64()*5
		txRate := 100.0 + rand.Float64()*400
		rxRate := 150.0 + rand.Float64()*500
		
		metrics = append(metrics, TimeSeriesMetric{
			Timestamp: timestamp,
			Values: map[string]interface{}{
				"cpu":            math.Min(cpuBase, 95.0),
				"memory":         math.Min(memBase, 90.0),
				"temperature":    math.Min(tempBase, 75.0),
				"power":          18.0 + rand.Float64()*8,
				"tx_rate":        txRate,
				"rx_rate":        rxRate,
				"error_rate":     rand.Float64() * 0.5,
				"channel_util_24": 30.0 + rand.Float64()*40,
				"channel_util_5":  20.0 + rand.Float64()*30,
				"active_clients":  2 + rand.Intn(4),
			},
		})
	}
	
	return metrics
}
