//go:build windows

package telemetry

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestReadWindowsOHMTemperatures_Success(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"Text": "",
			"Children": [{
				"Text": "Host",
				"Children": [{
					"Text": "CPU",
					"Children": [
						{"Text": "Core #1", "SensorType": "Temperature", "Value": 45.5, "Max": "100\u00b0C"},
						{"Text": "Core #2", "SensorType": "Temperature", "Value": "47.2 \u00b0C", "Max": "105"},
						{"Text": "Core #3", "Value": "50.0 \u00b0C", "Max": "99"} // missing SensorType but under CPU/Temperatures
					]
				}]
			}]
		}`))
	}))
	defer server.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	temps, err := readWindowsOHMTemperatures(port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(temps) != 3 {
		t.Fatalf("expected 3 temps, got %d", len(temps))
	}
	if temps[0].SensorKey == "" || temps[1].SensorKey == "" {
		t.Fatalf("expected sensor keys to be populated")
	}
	if temps[0].Temperature != 45.5 {
		t.Errorf("expected first temp 45.5, got %v", temps[0].Temperature)
	}
	if temps[0].High != 100 {
		t.Errorf("expected first max 100, got %v", temps[0].High)
	}
	if temps[1].Temperature != 47.2 {
		t.Errorf("expected second temp 47.2, got %v", temps[1].Temperature)
	}
	if temps[1].High != 105 {
		t.Errorf("expected second max 105, got %v", temps[1].High)
	}
	if temps[2].Temperature != 50 {
		t.Errorf("expected third temp 50, got %v", temps[2].Temperature)
	}
	if temps[2].High != 99 {
		t.Errorf("expected third max 99, got %v", temps[2].High)
	}
}

func TestReadWindowsOHMTemperatures_HTTPFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer server.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	if _, err := readWindowsOHMTemperatures(port); err == nil {
		t.Fatalf("expected error for non-200 response")
	}
}

// A port that is not one is refused, naming the setting; 0 and below were
// read as 8085 before.
func TestReadWindowsOHMTemperatures_RefusesAnInvalidPort(t *testing.T) {
	for _, port := range []int{0, -1, 65536} {
		if _, err := readWindowsOHMTemperatures(port); err == nil || !strings.Contains(err.Error(), "openHardwareMonitorPort") {
			t.Fatalf("readWindowsOHMTemperatures(%d) error = %v, want one naming openHardwareMonitorPort", port, err)
		}
	}
}
