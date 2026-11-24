package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
)

const (
	controlName      = "io.github.nex_s.kerntun"
	controlInterface = controlName
	controlAction    = controlName + ".control"
	upUnit           = "kerntun-up.service"
	clientUnit       = "kerntun-client.service"
	upPath           = dbus.ObjectPath("/org/freedesktop/systemd1/unit/kerntun_2dup_2eservice")
	clientPath       = dbus.ObjectPath("/org/freedesktop/systemd1/unit/kerntun_2dclient_2deservice")
	controlPath      = dbus.ObjectPath("/io/github/nex_s/kerntun")
)

var modeLine = regexp.MustCompile(`(?m)^([ \t]*mode[ \t]*=[ \t]*)"([^"]+)"([ \t]*(?:#.*)?)$`)

type control struct {
	conn   *dbus.Conn
	props  *prop.Properties
	config string

	mu        sync.Mutex
	busy      bool // SetEnabled's systemctl call is running; its own refresh follows
	state     string
	mode      string
	lastError string
}

func runControl(path string) error {
	mode, err := readMode(path)
	if err != nil {
		return err
	}
	conn, err := dbus.SystemBus()
	if err != nil {
		return err
	}
	c := &control{conn: conn, config: path, state: "off", mode: mode}
	c.props, err = prop.Export(conn, controlPath, prop.Map{
		controlInterface: {
			"State":     {Value: c.state, Emit: prop.EmitTrue},
			"Mode":      {Value: c.mode, Emit: prop.EmitTrue},
			"LastError": {Value: "", Emit: prop.EmitTrue},
		},
	})
	if err != nil {
		return err
	}
	if err := conn.Export(c, controlPath, controlInterface); err != nil {
		return err
	}

	reply, err := conn.RequestName(controlName, dbus.NameFlagDoNotQueue)
	if err != nil {
		return err
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return errors.New("D-Bus name is already owned")
	}

	// systemd announces every change of the two units as PropertiesChanged; the
	// states are then read once per burst of signals.
	signals := make(chan *dbus.Signal, 16)
	for _, path := range []dbus.ObjectPath{upPath, clientPath} {
		if err := conn.AddMatchSignal(dbus.WithMatchObjectPath(path),
			dbus.WithMatchInterface("org.freedesktop.DBus.Properties"), dbus.WithMatchMember("PropertiesChanged")); err != nil {
			return err
		}
	}
	conn.Signal(signals)
	c.refresh()
	for range signals {
		for len(signals) > 0 {
			<-signals
		}
		c.refresh()
	}
	return errors.New("system bus connection lost")
}

func (c *control) SetEnabled(sender dbus.Sender, enabled bool) *dbus.Error {
	if err := c.authorize(sender); err != nil {
		return dbus.MakeFailedError(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy || c.state == "starting" || c.state == "stopping" {
		return dbus.MakeFailedError(errors.New("another operation is in progress"))
	}
	if enabled && c.state == "on" || !enabled && c.state == "off" {
		return nil
	}
	c.busy = true
	if enabled {
		c.setStateLocked("starting", nil)
	} else {
		c.setStateLocked("stopping", nil)
	}
	go c.setEnabled(enabled)
	return nil
}

func (c *control) setEnabled(enabled bool) {
	action := "start"
	if !enabled {
		action = "stop"
	}
	_, err := systemctl(action, upUnit)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.busy = false
	if err != nil {
		c.setStateLocked("error", err)
	}
	c.refreshLocked()
}

func (c *control) SetMode(sender dbus.Sender, mode string) *dbus.Error {
	if err := c.authorize(sender); err != nil {
		return dbus.MakeFailedError(err)
	}
	if mode != "smart" && mode != "global" {
		return dbus.MakeFailedError(errors.New("mode must be smart or global"))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy || c.state == "starting" || c.state == "stopping" {
		return dbus.MakeFailedError(errors.New("another operation is in progress"))
	}
	if c.state != "on" && c.state != "off" {
		return dbus.MakeFailedError(errors.New("mode can only be changed while on or off"))
	}
	if mode == c.mode {
		return nil
	}
	if err := writeMode(c.config, mode); err != nil {
		c.setStateLocked("error", err)
		return dbus.MakeFailedError(err)
	}
	c.setModeLocked(mode)
	if c.state == "on" {
		c.setStateLocked("starting", nil)
		if _, err := systemctl("restart", clientUnit); err != nil {
			c.setStateLocked("error", err)
			return dbus.MakeFailedError(err)
		}
	}
	c.refreshLocked()
	return nil
}

func (c *control) authorize(sender dbus.Sender) error {
	subject := struct {
		Kind    string
		Details map[string]dbus.Variant
	}{"system-bus-name", map[string]dbus.Variant{"name": dbus.MakeVariant(string(sender))}}
	obj := c.conn.Object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority")
	var result struct {
		IsAuthorized bool
		IsChallenge  bool
		Details      map[string]string
	}
	if err := obj.Call("org.freedesktop.PolicyKit1.Authority.CheckAuthorization", 0,
		subject, controlAction, map[string]string{}, uint32(1), "").Store(&result); err != nil {
		return err
	}
	if !result.IsAuthorized {
		return errors.New("not authorized")
	}
	return nil
}

func (c *control) refresh() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.busy {
		c.refreshLocked()
	}
}

func (c *control) refreshLocked() {
	out, err := systemctl("show", "--property=ActiveState", "--value", upUnit, clientUnit)
	if err != nil {
		c.setStateLocked("error", err)
		return
	}
	mode, err := readMode(c.config)
	if err != nil {
		c.setStateLocked("error", err)
		return
	}
	c.setModeLocked(mode)

	states := strings.Fields(string(out)) // one per unit
	up, client := states[0], states[1]
	switch {
	case up == "failed" || client == "failed":
		c.setStateLocked("error", fmt.Errorf("service failed: %s=%s, %s=%s", upUnit, up, clientUnit, client))
	case up == "deactivating":
		c.setStateLocked("stopping", nil)
	case up == "activating" || up == "active" && client == "activating":
		c.setStateLocked("starting", nil)
	case up == "active" && client == "active":
		c.setStateLocked("on", nil)
	case up == "inactive" && client == "inactive":
		c.setStateLocked("off", nil)
	default:
		c.setStateLocked("error", fmt.Errorf("unexpected service state: %s=%s, %s=%s", upUnit, up, clientUnit, client))
	}
}

func systemctl(args ...string) ([]byte, error) {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (c *control) setStateLocked(state string, err error) {
	message := ""
	if err != nil {
		message = err.Error()
	}
	if c.state == state && c.lastError == message {
		return
	}
	c.state = state
	c.lastError = message
	c.props.SetMust(controlInterface, "State", state)
	c.props.SetMust(controlInterface, "LastError", message)
}

func (c *control) setModeLocked(mode string) {
	if c.mode == mode {
		return
	}
	c.mode = mode
	c.props.SetMust(controlInterface, "Mode", mode)
}

func readMode(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	matches := modeLine.FindAllSubmatch(data, -1)
	if len(matches) != 1 {
		return "", fmt.Errorf("%s: expected one mode setting", path)
	}
	mode := string(matches[0][2])
	if mode != "smart" && mode != "global" {
		return "", fmt.Errorf("%s: unknown mode %q", path, mode)
	}
	return mode, nil
}

func writeMode(path, mode string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	matches := modeLine.FindAllSubmatchIndex(data, -1)
	if len(matches) != 1 {
		return fmt.Errorf("%s: expected one mode setting", path)
	}
	m := matches[0]
	updated := make([]byte, 0, len(data))
	updated = append(updated, data[:m[4]]...)
	updated = append(updated, mode...)
	updated = append(updated, data[m[5]:]...)

	f, err := os.CreateTemp(filepath.Dir(path), ".client.toml-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(updated); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
