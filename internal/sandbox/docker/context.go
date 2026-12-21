package docker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/moby/moby/client"
)

const (
	defaultDockerContext = "default"
	dockerEndpointName   = "docker"
)

// dockerEndpoint is the address of the Docker Engine tailsuite connects to,
// and the Docker context that chose it. "default" is the docker CLI's virtual
// context: DOCKER_HOST, or the default socket.
type dockerEndpoint struct {
	host    string
	context string
}

// resolveEndpoint chooses the Docker Engine endpoint the way the docker CLI
// does (docker/cli's resolveContextName and getDockerEndPoint): DOCKER_HOST,
// then DOCKER_CONTEXT, then currentContext in the Docker config, then the
// default socket. DOCKER_CONFIG chooses the Docker config directory.
func resolveEndpoint() (dockerEndpoint, error) {
	return resolveEndpointFrom(os.Getenv, dockerConfigDir())
}

// resolveEndpointFrom is resolveEndpoint with the environment and config
// directory supplied, for tests.
func resolveEndpointFrom(getenv func(string) string, configDir string) (dockerEndpoint, error) {
	if host := getenv("DOCKER_HOST"); host != "" {
		if err := checkSSH(host, defaultDockerContext, true); err != nil {
			return dockerEndpoint{}, err
		}
		return dockerEndpoint{host: host, context: defaultDockerContext}, nil
	}

	name := getenv("DOCKER_CONTEXT")
	if name == "" {
		current, err := currentDockerContext(configDir)
		if err != nil {
			return dockerEndpoint{}, err
		}
		name = current
	}
	if name == "" || name == defaultDockerContext {
		return dockerEndpoint{host: client.DefaultDockerHost, context: defaultDockerContext}, nil
	}

	host, err := dockerContextHost(configDir, name)
	if err != nil {
		return dockerEndpoint{}, err
	}
	if err := checkSSH(host, name, false); err != nil {
		return dockerEndpoint{}, err
	}
	return dockerEndpoint{host: host, context: name}, nil
}

// dockerConfigDir is where the docker CLI keeps config.json and contexts:
// DOCKER_CONFIG when set, else ~/.docker.
func dockerConfigDir() string {
	if dir := os.Getenv("DOCKER_CONFIG"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".docker")
}

// currentDockerContext reads currentContext from config.json. A missing
// config file means no context is selected; a malformed one is an error
// rather than silently connecting somewhere else.
func currentDockerContext(configDir string) (string, error) {
	if configDir == "" {
		return "", nil
	}
	path := filepath.Join(configDir, "config.json")
	data, err := os.ReadFile(path) //nolint:gosec // G304: the user's Docker config
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("docker: reading Docker config %s: %w", path, err)
	}
	if strings.TrimSpace(string(data)) == "" {
		return "", nil
	}
	var cfg struct {
		CurrentContext string `json:"currentContext"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("docker: parsing Docker config %s: %w", path, err)
	}
	return cfg.CurrentContext, nil
}

// contextMetadata is the part of a context's meta.json that names its Docker
// Engine endpoint.
type contextMetadata struct {
	Endpoints map[string]contextEndpointMeta `json:"Endpoints"`
}

type contextEndpointMeta struct {
	Host          string `json:"Host"`
	SkipTLSVerify bool   `json:"SkipTLSVerify"`
}

// dockerContextHost reads the docker endpoint host of a named Docker context.
// The docker CLI stores each context under contexts/meta/<bare-hex-sha256(name)>/.
func dockerContextHost(configDir, name string) (string, error) {
	if configDir == "" {
		return "", fmt.Errorf("docker: Docker context %q not found: no Docker config directory", name)
	}
	metaPath := filepath.Join(configDir, "contexts", "meta", contextDigest(name), "meta.json")
	data, err := os.ReadFile(metaPath) //nolint:gosec // G304: the user's Docker config
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("docker: Docker context %q not found (no %s)", name, metaPath)
	}
	if err != nil {
		return "", fmt.Errorf("docker: reading Docker context %q (%s): %w", name, metaPath, err)
	}
	var meta contextMetadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return "", fmt.Errorf("docker: parsing Docker context %q (%s): %w", name, metaPath, err)
	}
	ep, ok := meta.Endpoints[dockerEndpointName]
	if !ok {
		return "", fmt.Errorf("docker: Docker context %q has no docker endpoint in %s", name, metaPath)
	}
	if ep.Host == "" {
		return "", fmt.Errorf("docker: Docker context %q has an empty docker endpoint host in %s", name, metaPath)
	}
	if err := rejectContextTLS(configDir, name, ep); err != nil {
		return "", err
	}
	return ep.Host, nil
}

// rejectContextTLS refuses a context that uses TLS, naming the context. The
// docker CLI keeps context TLS material in contexts/tls/<bare-hex-sha256(name)>/docker/
// (ca.pem, cert.pem, key.pem), or sets SkipTLSVerify.
func rejectContextTLS(configDir, name string, ep contextEndpointMeta) error {
	if ep.SkipTLSVerify {
		return fmt.Errorf("docker: Docker context %q uses TLS (SkipTLSVerify), which tailsuite doesn't support; set DOCKER_HOST with DOCKER_TLS_VERIFY and DOCKER_CERT_PATH instead", name)
	}
	tlsDir := filepath.Join(configDir, "contexts", "tls", contextDigest(name), dockerEndpointName)
	entries, err := os.ReadDir(tlsDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("docker: reading TLS material for Docker context %q (%s): %w", name, tlsDir, err)
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			return fmt.Errorf("docker: Docker context %q has TLS material in %s, which tailsuite doesn't support; set DOCKER_HOST with DOCKER_TLS_VERIFY and DOCKER_CERT_PATH instead", name, tlsDir)
		}
	}
	return nil
}

// checkSSH refuses an ssh:// host, naming the context that chose it.
func checkSSH(host, context string, fromEnv bool) error {
	scheme, _, _ := strings.Cut(host, "://")
	if !strings.EqualFold(scheme, "ssh") {
		return nil
	}
	if fromEnv {
		return fmt.Errorf("docker: DOCKER_HOST %s is an ssh:// host (context %q), which tailsuite can't connect to", host, context)
	}
	return fmt.Errorf("docker: Docker context %q uses an ssh:// host (%s), which tailsuite can't connect to", context, host)
}

// contextDigest is the directory name the docker CLI gives a context in its
// store: the bare hex SHA-256 of the context name, with no "sha256:" prefix.
func contextDigest(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:])
}

// unreachableError is the error when the Docker Engine doesn't answer at the
// host the resolved context chose.
func unreachableError(host, context string, err error) error {
	return fmt.Errorf("docker: can't reach the Docker Engine at %s (context %q; is it running? DOCKER_HOST, DOCKER_CONTEXT or `docker context use` chooses another): %w", host, context, err)
}
