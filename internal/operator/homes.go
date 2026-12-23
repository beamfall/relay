package operator

import (
	"errors"
	"fmt"
	"os"

	"github.com/beamfall/relay/internal/servers"
)

// Hostnames lists the registered homes.
func (i *Installation) Hostnames() ([]string, error) {
	list, err := servers.Load(i.relayPath("servers.json"))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(list.Servers))
	for _, server := range list.Servers {
		names = append(names, server.Hostname)
	}
	return names, nil
}

// AddServer registers hostname with a new secret and writes its connection file.
// relayd applies the change without a restart. With replace, an existing home
// gets a new secret and its old connection file stops working.
func (i *Installation) AddServer(hostname string, replace bool) (servers.Connection, string, error) {
	hostname, err := servers.NormalizeHostname(hostname)
	if err != nil {
		return servers.Connection{}, "", err
	}
	unlock, err := i.lock()
	if err != nil {
		return servers.Connection{}, "", err
	}
	defer unlock()
	list, err := servers.Load(i.relayPath("servers.json"))
	if err != nil {
		return servers.Connection{}, "", err
	}
	if _, exists := list.Find(hostname); exists && !replace {
		return servers.Connection{}, "", fmt.Errorf("%s is already registered; its connection file is %s. Use --replace to give it a new secret, which disconnects the home until it imports the new file", hostname, i.Display(i.connectionPath(hostname)))
	}
	ca, err := os.ReadFile(i.operatorPath("ca.crt"))
	if err != nil {
		return servers.Connection{}, "", err
	}
	connection, server, err := newConnection(hostname, i.Endpoint(), ca)
	if err != nil {
		return servers.Connection{}, "", err
	}
	raw, err := connection.Marshal()
	if err != nil {
		return servers.Connection{}, "", err
	}
	list = list.Without(hostname)
	list.Servers = append(list.Servers, server)
	path := i.connectionPath(hostname)
	// The connection file goes first: a secret relayd accepts but nobody holds
	// would be lost, while an unused file is replaced by the next attempt.
	if err := i.replaceFile(path, raw, 0o600, 0, 0); err != nil {
		return servers.Connection{}, "", err
	}
	if err := i.writeServers(list); err != nil {
		return servers.Connection{}, "", fmt.Errorf("%w; run the command again", err)
	}
	return connection, path, nil
}

// RemoveServer stops accepting hostname and deletes its connection file. A running
// relay closes the home's connection when it next reads the servers file.
func (i *Installation) RemoveServer(hostname string) error {
	hostname, err := servers.NormalizeHostname(hostname)
	if err != nil {
		return err
	}
	unlock, err := i.lock()
	if err != nil {
		return err
	}
	defer unlock()
	list, err := servers.Load(i.relayPath("servers.json"))
	if err != nil {
		return err
	}
	if _, exists := list.Find(hostname); !exists {
		return fmt.Errorf("%s is not registered; `%s` shows the names that are", hostname, i.Command("list"))
	}
	if err := i.writeServers(list.Without(hostname)); err != nil {
		return err
	}
	if err := os.Remove(i.connectionPath(hostname)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s was removed, but its connection file was not: %w", hostname, err)
	}
	return nil
}

func (i *Installation) writeServers(list servers.List) error {
	raw, err := list.Marshal()
	if err != nil {
		return err
	}
	return i.replaceFile(i.relayPath("servers.json"), raw, 0o600, i.state.RelayUID, i.state.RelayGID)
}

func newConnection(hostname, endpoint string, ca []byte) (servers.Connection, servers.Server, error) {
	secret, err := servers.NewSecret()
	if err != nil {
		return servers.Connection{}, servers.Server{}, err
	}
	return servers.Connection{Version: 1, Endpoint: endpoint, Hostname: hostname, CA: string(ca), Secret: secret},
		servers.Server{Hostname: hostname, Secret: secret}, nil
}
