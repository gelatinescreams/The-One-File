<!--THEONEFILE_CONFIG
{
  "nodeData": {
    "internet": {
      "shape": "cloud",
      "name": "Internet",
      "ip": "",
      "role": "",
      "tags": [
        "wan"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": true,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "ont": {
      "shape": "gateway",
      "name": "Fiber ONT",
      "ip": "WAN 198.51.100.24",
      "role": "",
      "tags": [
        "wan",
        "isp"
      ],
      "notes": [
        "ISP owned ONT in bridge mode. Public address 198.51.100.24 handed to OPNsense by DHCP."
      ],
      "mac": "02:00:5E:10:00:01",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": true,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "opnsense": {
      "shape": "firewall",
      "name": "OPNsense",
      "ip": "10.10.10.1",
      "role": "Firewall and router",
      "tags": [
        "core",
        "firewall",
        "dhcp"
      ],
      "notes": [
        "<h3>OPNsense edge firewall</h3><p>Fanless four port box. 2.5GbE WAN to the ONT, 10GbE trunk to the core switch with every VLAN tagged.</p><ul><li>DHCP and Unbound forwarding to AdGuard Home</li><li>Inter VLAN rules: IoT and Guest can only reach the internet</li><li>WireGuard on UDP 51820 for roaming devices</li><li>Nightly config backup to the NAS</li></ul><table><thead><tr><th>VLAN</th><th>Name</th><th>Subnet</th></tr></thead><tbody><tr><td>10</td><td>Mgmt</td><td>10.10.10.0/24</td></tr><tr><td>20</td><td>Servers</td><td>10.10.20.0/24</td></tr><tr><td>30</td><td>IoT</td><td>10.10.30.0/24</td></tr><tr><td>40</td><td>Guest</td><td>10.10.40.0/24</td></tr><tr><td>99</td><td>WireGuard</td><td>10.10.99.0/24</td></tr></tbody></table><pre><code>[Interface]\nAddress = 10.10.99.1/24\nListenPort = 51820\n\n[Peer]\n# roaming laptop\nAllowedIPs = 10.10.99.10/32</code></pre>"
      ],
      "mac": "02:00:5E:10:00:02",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer3",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "wireguard": {
      "shape": "vpn",
      "name": "WireGuard",
      "ip": "10.10.99.1",
      "role": "VPN endpoint",
      "tags": [
        "vpn",
        "remote access"
      ],
      "notes": [
        "Runs on OPNsense. Peers get 10.10.99.0/24 and DNS from AdGuard Home."
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer3",
      "assignedRack": "",
      "hostedOn": "opnsense",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "laptop": {
      "shape": "laptop",
      "name": "Roaming Laptop",
      "ip": "10.10.99.10",
      "role": "",
      "tags": [
        "client",
        "remote"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "offsite": {
      "shape": "bucket",
      "name": "Offsite Backup",
      "ip": "Object storage bucket",
      "role": "",
      "tags": [
        "backup",
        "offsite"
      ],
      "notes": [
        "Encrypted restic repository. 30 daily, 12 monthly snapshots."
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer2",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "core": {
      "shape": "switch",
      "name": "Core Switch",
      "ip": "10.10.10.2",
      "role": "8 port 10G SFP+",
      "tags": [
        "core",
        "10g"
      ],
      "notes": [
        "<h3>Port map</h3><ul><li>SFP+ 1: OPNsense trunk</li><li>SFP+ 2: PoE switch</li><li>SFP+ 3 to 5: pve1, pve2, NAS</li><li>SFP+ 8: spare</li></ul>"
      ],
      "mac": "02:00:5E:10:00:03",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "pve1": {
      "shape": "server",
      "name": "pve1",
      "ip": "10.10.20.11",
      "role": "Proxmox VE",
      "tags": [
        "proxmox",
        "cluster"
      ],
      "notes": [
        "<h3>Proxmox node pve1</h3><ul><li>Ryzen 7, 64 GB ECC, 2 x 1 TB NVMe ZFS mirror</li><li>Dual 10GbE: vmbr0 VLAN aware bridge</li><li>Clustered with pve2, QDevice runs on the NAS</li></ul><pre><code>pvecm status\nQuorate: Yes\nNodes: 2 plus QDevice\nTotal votes: 3</code></pre>"
      ],
      "mac": "02:00:5E:20:00:11",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": "grp-cluster",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "pve2": {
      "shape": "server",
      "name": "pve2",
      "ip": "10.10.20.12",
      "role": "Proxmox VE",
      "tags": [
        "proxmox",
        "cluster"
      ],
      "notes": [
        "Second cluster node. Mini PC, 32 GB RAM, 10GbE through a Thunderbolt adapter."
      ],
      "mac": "02:00:5E:20:00:12",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": "grp-cluster",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "nas": {
      "shape": "nas",
      "name": "NAS",
      "ip": "10.10.20.20",
      "role": "TrueNAS, 4 x 12 TB RAIDZ1",
      "tags": [
        "storage",
        "nfs",
        "smb"
      ],
      "notes": [
        "<h3>Backups</h3><ol><li>Proxmox Backup Server pulls every VM at 01:00</li><li>NAS snapshots every hour, kept for 48 hours</li><li>Offsite sync at 03:00, encrypted before upload</li></ol><p><b>Rule:</b> three copies, two media, one offsite.</p>"
      ],
      "mac": "02:00:5E:20:00:20",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "haos": {
      "shape": "vm",
      "name": "Home Assistant",
      "ip": "10.10.20.30",
      "role": "VM",
      "tags": [
        "automation"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer4",
      "assignedRack": "",
      "hostedOn": "pve1",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "docker": {
      "shape": "docker",
      "name": "Docker Host",
      "ip": "10.10.20.31",
      "role": "VM",
      "tags": [
        "containers"
      ],
      "notes": [
        "<h3>Containers</h3><ul><li>Jellyfin</li><li>Immich</li><li>Vaultwarden</li><li>Uptime Kuma</li></ul>"
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer4",
      "assignedRack": "",
      "hostedOn": "pve1",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "adguard": {
      "shape": "container",
      "name": "AdGuard Home",
      "ip": "10.10.20.53",
      "role": "LXC, DNS",
      "tags": [
        "dns"
      ],
      "notes": [
        "Primary DNS for every VLAN. Upstream DNS over TLS. Local zone lab.home.arpa."
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer2",
      "assignedRack": "",
      "hostedOn": "pve2",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "caddy": {
      "shape": "container",
      "name": "Reverse Proxy",
      "ip": "10.10.20.80",
      "role": "LXC, Caddy",
      "tags": [
        "proxy",
        "tls"
      ],
      "notes": [
        "Wildcard certificate for *.lab.home.arpa. Only reachable from LAN and WireGuard."
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer2",
      "assignedRack": "",
      "hostedOn": "pve2",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "pbs": {
      "shape": "vm",
      "name": "Backup Server",
      "ip": "10.10.20.40",
      "role": "Proxmox Backup Server",
      "tags": [
        "backup"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer2",
      "assignedRack": "",
      "hostedOn": "pve2",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "poe": {
      "shape": "switch",
      "name": "PoE Switch",
      "ip": "10.10.10.3",
      "role": "16 port 2.5GbE PoE",
      "tags": [
        "poe",
        "access"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "ap1": {
      "shape": "access-point",
      "name": "AP Living Room",
      "ip": "10.10.10.21",
      "role": "Wi Fi 7 AP",
      "tags": [
        "wifi"
      ],
      "notes": [
        "SSIDs: Willow (VLAN 10 and 20 by key), Willow IoT (VLAN 30), Willow Guest (VLAN 40)."
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "kvm": {
      "shape": "pi",
      "name": "PiKVM",
      "ip": "10.10.10.5",
      "role": "Out of band console",
      "tags": [
        "oob"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer3",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "ap2": {
      "shape": "access-point",
      "name": "AP Office",
      "ip": "10.10.10.22",
      "role": "Wi Fi 7 AP",
      "tags": [
        "wifi"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "zigbee": {
      "shape": "hub",
      "name": "Zigbee Hub",
      "ip": "10.10.30.10",
      "role": "Ethernet coordinator",
      "tags": [
        "zigbee"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "doorbell": {
      "shape": "doorbell",
      "name": "Doorbell",
      "ip": "10.10.30.20",
      "role": "RTSP camera",
      "tags": [
        "camera"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "tv": {
      "shape": "smart-tv",
      "name": "Living Room TV",
      "ip": "10.10.30.30",
      "role": "",
      "tags": [
        "media"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "thermo": {
      "shape": "thermostat",
      "name": "Thermostat",
      "ip": "10.10.30.40",
      "role": "",
      "tags": [
        "climate"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "guest1": {
      "shape": "laptop",
      "name": "Guest Laptop",
      "ip": "10.10.40.101",
      "role": "",
      "tags": [
        "guest"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "guest2": {
      "shape": "phone",
      "name": "Guest Phone",
      "ip": "10.10.40.102",
      "role": "",
      "tags": [
        "guest"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer1",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": null,
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    }
  },
  "edgeData": {
    "list": [
      {
        "id": "edge-net-22",
        "from": "internet",
        "to": "ont",
        "width": 5.8,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "2 Gbps fiber",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-23",
        "from": "ont",
        "to": "opnsense",
        "width": 5.8,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "2.5GbE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-24",
        "from": "opnsense",
        "to": "core",
        "width": 7,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10GbE trunk",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-25",
        "from": "wireguard",
        "to": "laptop",
        "width": 4.7,
        "color": "#a855f7",
        "direction": "both",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "label": "WireGuard",
        "animate": true,
        "animationStyle": "dots",
        "animationSpeed": 1.5,
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-26",
        "from": "core",
        "to": "pve1",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "SFP+ 3",
        "toPort": "enp1s0",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10GbE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-27",
        "from": "core",
        "to": "pve2",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "SFP+ 4",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10GbE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-28",
        "from": "core",
        "to": "nas",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "SFP+ 5",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10GbE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-29",
        "from": "core",
        "to": "poe",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [
          "10GbE trunk carrying VLAN 10, 30 and 40"
        ],
        "fromPort": "SFP+ 2",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-30",
        "from": "poe",
        "to": "ap1",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "2.5GbE PoE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-31",
        "from": "poe",
        "to": "ap2",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "2.5GbE PoE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-32",
        "from": "poe",
        "to": "kvm",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "1GbE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-33",
        "from": "ap1",
        "to": "zigbee",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "VLAN 30",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-34",
        "from": "ap1",
        "to": "doorbell",
        "width": 4.7,
        "color": "#94a3b8",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dotted",
        "routing": "straight",
        "label": "VLAN 30",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-35",
        "from": "ap2",
        "to": "tv",
        "width": 4.7,
        "color": "#94a3b8",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dotted",
        "routing": "straight",
        "label": "VLAN 30",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-36",
        "from": "ap2",
        "to": "thermo",
        "width": 4.7,
        "color": "#94a3b8",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dotted",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-37",
        "from": "pbs",
        "to": "nas",
        "width": 4.7,
        "color": "#f97316",
        "direction": "forward",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "label": "NFS",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-net-38",
        "from": "nas",
        "to": "offsite",
        "width": 4.7,
        "color": "#f97316",
        "direction": "forward",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "label": "Nightly sync",
        "animate": true,
        "animationStyle": "arrows",
        "animationSpeed": 1.5,
        "_pairIndex": 0,
        "_pairTotal": 1
      }
    ]
  },
  "rectData": {
    "list": [
      {
        "id": "rect-net-9",
        "x": 150,
        "y": 1486,
        "width": 1316,
        "height": 764,
        "color": "#3b82f6",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-net-12",
        "x": 1520,
        "y": 1486,
        "width": 713,
        "height": 764,
        "color": "#f59e0b",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-net-15",
        "x": 2288,
        "y": 1486,
        "width": 712,
        "height": 764,
        "color": "#10b981",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-net-18",
        "x": 3055,
        "y": 1486,
        "width": 713,
        "height": 764,
        "color": "#a855f7",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      }
    ]
  },
  "textData": {
    "list": [
      {
        "id": "text-net-1",
        "x": 177,
        "y": 273,
        "content": "Willow Creek Homelab",
        "fontSize": 63,
        "color": "#e2e8f0",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-2",
        "x": 177,
        "y": 341,
        "content": "Network overview with VLANs, Proxmox, storage and remote access",
        "fontSize": 27,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-3",
        "x": 177,
        "y": 395,
        "content": "Layers: Physical, Services, Security, Apps",
        "fontSize": 22,
        "color": "#64748b",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-4",
        "x": 2014,
        "y": 327,
        "content": "Published through the reverse proxy",
        "fontSize": 30,
        "color": "#93c5fd",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-5",
        "x": 2014,
        "y": 382,
        "content": "Jellyfin at media.lab.home.arpa\nImmich at photos.lab.home.arpa\nVaultwarden at vault.lab.home.arpa\nUptime Kuma at status.lab.home.arpa\nHome Assistant at ha.lab.home.arpa",
        "fontSize": 23,
        "color": "#cbd5e1",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-7",
        "x": 177,
        "y": 450,
        "content": "Recording: press play to watch Home Assistant live migrate to pve2 and back",
        "fontSize": 23,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "italic",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-8",
        "x": 2836,
        "y": 450,
        "content": "LAN and WireGuard only.\nNothing is port forwarded.\nDNS: AdGuard Home rewrites\n*.lab.home.arpa to 10.10.20.80",
        "fontSize": 23,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-10",
        "x": 183,
        "y": 1549,
        "content": "Servers  VLAN 20",
        "fontSize": 41,
        "color": "#3b82f6",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-11",
        "x": 183,
        "y": 1601,
        "content": "10.10.20.0/24  Proxmox cluster, storage, core services",
        "fontSize": 27,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-13",
        "x": 1553,
        "y": 1549,
        "content": "Mgmt  VLAN 10",
        "fontSize": 41,
        "color": "#f59e0b",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-14",
        "x": 1553,
        "y": 1601,
        "content": "10.10.10.0/24  switches, APs, out of band",
        "fontSize": 27,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-16",
        "x": 2321,
        "y": 1549,
        "content": "IoT  VLAN 30",
        "fontSize": 41,
        "color": "#10b981",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-17",
        "x": 2321,
        "y": 1601,
        "content": "10.10.30.0/24  internet only, no LAN access",
        "fontSize": 27,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-19",
        "x": 3088,
        "y": 1549,
        "content": "Guest  VLAN 40",
        "fontSize": 41,
        "color": "#a855f7",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-20",
        "x": 3088,
        "y": 1601,
        "content": "10.10.40.0/24  client isolation on",
        "fontSize": 27,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-net-21",
        "x": 3110,
        "y": 2032,
        "content": "Guest SSID is broadcast by both APs.\nInternet only, 50 Mbps per client,\nportal disabled.",
        "fontSize": 23,
        "color": "#c4b5fd",
        "fontWeight": "normal",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      }
    ]
  },
  "imageData": {
    "list": [
      {
        "id": "img-net-6",
        "name": "Lab badge",
        "x": 3207.5,
        "y": 150.5,
        "width": 641,
        "height": 229,
        "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMjAwIiB2aWV3Qm94PSIwIDAgNTYwIDIwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIxOTYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMDAiIGN5PSIxMDAiIHI9IjY0IiBmaWxsPSIjMzhiZGY4IiBvcGFjaXR5PSIwLjE4IiBzdHJva2U9IiMzOGJkZjgiIHN0cm9rZS13aWR0aD0iNiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTI0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iNjgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiMzOGJkZjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiPlc8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSI5NiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjQwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5Ij5XaWxsb3cgQ3JlZWsgTGFiPC90ZXh0Pjx0ZXh0IHg9IjE5MCIgeT0iMTQyIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjQiIGZpbGw9IiM5NGEzYjgiPlNpbmNlIDIwMTksIDIyIHNlcnZpY2VzPC90ZXh0Pjwvc3ZnPg==",
        "opacity": 1,
        "border": "none",
        "shadow": "none",
        "notes": [
          "Printed on the rack door and the label maker tape."
        ],
        "baseWidth": 641,
        "baseHeight": 229
      }
    ]
  },
  "edgeLegend": {
    "#22c55e": "WAN and internet",
    "#3b82f6": "10GbE backbone",
    "#14b8a6": "2.5GbE PoE",
    "#a855f7": "WireGuard tunnel",
    "#f97316": "Backup traffic",
    "#94a3b8": "Wireless clients"
  },
  "zoneLegend": {},
  "zonePresets": {},
  "nodePositions": {
    "internet": {
      "x": 1493,
      "y": 286
    },
    "ont": {
      "x": 1493,
      "y": 641
    },
    "opnsense": {
      "x": 1493,
      "y": 995
    },
    "wireguard": {
      "x": 2288,
      "y": 995
    },
    "laptop": {
      "x": 3110,
      "y": 995
    },
    "offsite": {
      "x": 547,
      "y": 995
    },
    "core": {
      "x": 1493,
      "y": 1323
    },
    "pve1": {
      "x": 369,
      "y": 1705
    },
    "pve2": {
      "x": 808,
      "y": 1705
    },
    "nas": {
      "x": 1246,
      "y": 1705
    },
    "haos": {
      "x": 260,
      "y": 2059
    },
    "docker": {
      "x": 506,
      "y": 2059
    },
    "adguard": {
      "x": 739,
      "y": 2059
    },
    "caddy": {
      "x": 972,
      "y": 2059
    },
    "pbs": {
      "x": 1246,
      "y": 2059
    },
    "poe": {
      "x": 1726,
      "y": 1705
    },
    "ap1": {
      "x": 2055,
      "y": 1705
    },
    "kvm": {
      "x": 1726,
      "y": 2059
    },
    "ap2": {
      "x": 2055,
      "y": 2059
    },
    "zigbee": {
      "x": 2480,
      "y": 1705
    },
    "doorbell": {
      "x": 2809,
      "y": 1705
    },
    "tv": {
      "x": 2480,
      "y": 2059
    },
    "thermo": {
      "x": 2809,
      "y": 2059
    },
    "guest1": {
      "x": 3247,
      "y": 1705
    },
    "guest2": {
      "x": 3576,
      "y": 1705
    }
  },
  "nodeSizes": {
    "internet": 95,
    "ont": 71,
    "opnsense": 79,
    "wireguard": 65,
    "laptop": 68,
    "offsite": 71,
    "core": 76,
    "pve1": 74,
    "pve2": 74,
    "nas": 74,
    "haos": 55,
    "docker": 55,
    "adguard": 55,
    "caddy": 55,
    "pbs": 55,
    "poe": 68,
    "ap1": 63,
    "kvm": 57,
    "ap2": 63,
    "zigbee": 57,
    "doorbell": 57,
    "tv": 57,
    "thermo": 57,
    "guest1": 60,
    "guest2": 55
  },
  "nodeStyles": {
    "internet": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "ont": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "opnsense": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "wireguard": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "laptop": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "offsite": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "core": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "pve1": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "pve2": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "nas": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "haos": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "docker": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "adguard": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "caddy": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "pbs": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "poe": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "ap1": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "kvm": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "ap2": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "zigbee": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "doorbell": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "tv": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "thermo": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "guest1": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "guest2": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    }
  },
  "page": {
    "title": "Willow Creek Homelab",
    "background": "",
    "topbarBg": "rgba(9, 12, 20, 0.9)",
    "topbarBorder": "#1f2533",
    "panel": "#0b0e13",
    "panelAlt": "#10141b",
    "accent": "#4fd1c5",
    "sidebarBg": "#10141b",
    "btnBg": "#0b0e13",
    "btnText": "#e2e8f0",
    "tagFill": "#1e293b",
    "tagText": "#e2e8f0",
    "tagBorder": "#475569",
    "inputBg": "#0b0e13",
    "inputText": "#e2e8f0",
    "inputBorder": "#1f2937",
    "inputFont": "Inter, system-ui, sans-serif",
    "inputFontSize": 14,
    "toolbarBg": "#0f172a",
    "toolbarBorder": "#1f2937",
    "toolbarText": "#94a3b8",
    "toolbarBtnBg": "#0b0e13",
    "toolbarBtnText": "#e2e8f0",
    "minimapDots": "#94a3b8",
    "canvasHintEnabled": true,
    "canvasHintText": "",
    "canvasHintBg": "#0f172a",
    "canvasHintColor": "#94a3b8",
    "danger": "#f56565",
    "textMain": "#e2e8f0",
    "textSoft": "#94a3b8",
    "topbarHeight": 52,
    "sidebarWidth": 350,
    "mobileFooterHeight": 40,
    "sidebarCollapsed": false,
    "nodeFill": "#1e293b",
    "nodeStroke": "#475569",
    "nodeTitle": "#e2e8f0",
    "nodeSub": "#94a3b8",
    "nodeTitleSize": 18,
    "nodeSubSize": 13,
    "nodeFont": "Inter, system-ui, sans-serif",
    "defaultEdge": "#475569",
    "selectionHandle": "#f59e0b",
    "selectionHandleSize": 8,
    "groupIndicator": "#4fd1c5",
    "canvasGradientTop": "#1e2532",
    "canvasGradientBottom": "#050608",
    "canvasBorder": "#475569",
    "canvasGrid": "#475569",
    "canvasGridSize": 50,
    "canvasGridEnabled": true,
    "rackFrameFill": "#0f172a",
    "rackGridEnabled": true,
    "rackFrameStroke": "#4fd1c5",
    "rackLineColor": "#475569",
    "rackTextColor": "#4fd1c5",
    "viewOnly": false,
    "defaultEdgeRouting": "straight",
    "animateConnections": false,
    "animationStyle": "arrows",
    "animationDirection": "all",
    "animationSpeed": 1.5,
    "mappingMode": "network",
    "canvasTemplate": "grid",
    "motionTrailsEnabled": true,
    "motionTrailLength": 8,
    "motionTrailStyle": "solid",
    "motionTrailArrow": true,
    "showPortLabels": true,
    "snapToGrid": true,
    "canvasWidth": 4000,
    "canvasHeight": 2400,
    "layerNames": {
      "layer1": "Physical",
      "layer2": "Services",
      "layer3": "Security",
      "layer4": "Apps"
    },
    "markDuplicateIps": false,
    "showHostedOnLinks": true,
    "autoPingEnabled": false,
    "autoPingInterval": 60
  },
  "canvas": {
    "zoom": 0.9803921568627451,
    "panX": -40,
    "panY": -330
  },
  "savedTopologyView": {
    "zoom": 0.9803921568627451,
    "panX": -40,
    "panY": -330
  },
  "tabViews": {
    "main": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -330
    },
    "tab-homelab-rack": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -380
    },
    "tab-homelab-iot": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -380
    }
  },
  "documentTabs": [
    {
      "id": "main",
      "name": "Network",
      "nodes": {
        "internet": {
          "shape": "cloud",
          "name": "Internet",
          "ip": "",
          "role": "",
          "tags": [
            "wan"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": true,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "ont": {
          "shape": "gateway",
          "name": "Fiber ONT",
          "ip": "WAN 198.51.100.24",
          "role": "",
          "tags": [
            "wan",
            "isp"
          ],
          "notes": [
            "ISP owned ONT in bridge mode. Public address 198.51.100.24 handed to OPNsense by DHCP."
          ],
          "mac": "02:00:5E:10:00:01",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": true,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "opnsense": {
          "shape": "firewall",
          "name": "OPNsense",
          "ip": "10.10.10.1",
          "role": "Firewall and router",
          "tags": [
            "core",
            "firewall",
            "dhcp"
          ],
          "notes": [
            "<h3>OPNsense edge firewall</h3><p>Fanless four port box. 2.5GbE WAN to the ONT, 10GbE trunk to the core switch with every VLAN tagged.</p><ul><li>DHCP and Unbound forwarding to AdGuard Home</li><li>Inter VLAN rules: IoT and Guest can only reach the internet</li><li>WireGuard on UDP 51820 for roaming devices</li><li>Nightly config backup to the NAS</li></ul><table><thead><tr><th>VLAN</th><th>Name</th><th>Subnet</th></tr></thead><tbody><tr><td>10</td><td>Mgmt</td><td>10.10.10.0/24</td></tr><tr><td>20</td><td>Servers</td><td>10.10.20.0/24</td></tr><tr><td>30</td><td>IoT</td><td>10.10.30.0/24</td></tr><tr><td>40</td><td>Guest</td><td>10.10.40.0/24</td></tr><tr><td>99</td><td>WireGuard</td><td>10.10.99.0/24</td></tr></tbody></table><pre><code>[Interface]\nAddress = 10.10.99.1/24\nListenPort = 51820\n\n[Peer]\n# roaming laptop\nAllowedIPs = 10.10.99.10/32</code></pre>"
          ],
          "mac": "02:00:5E:10:00:02",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "wireguard": {
          "shape": "vpn",
          "name": "WireGuard",
          "ip": "10.10.99.1",
          "role": "VPN endpoint",
          "tags": [
            "vpn",
            "remote access"
          ],
          "notes": [
            "Runs on OPNsense. Peers get 10.10.99.0/24 and DNS from AdGuard Home."
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "opnsense",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "laptop": {
          "shape": "laptop",
          "name": "Roaming Laptop",
          "ip": "10.10.99.10",
          "role": "",
          "tags": [
            "client",
            "remote"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "offsite": {
          "shape": "bucket",
          "name": "Offsite Backup",
          "ip": "Object storage bucket",
          "role": "",
          "tags": [
            "backup",
            "offsite"
          ],
          "notes": [
            "Encrypted restic repository. 30 daily, 12 monthly snapshots."
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "core": {
          "shape": "switch",
          "name": "Core Switch",
          "ip": "10.10.10.2",
          "role": "8 port 10G SFP+",
          "tags": [
            "core",
            "10g"
          ],
          "notes": [
            "<h3>Port map</h3><ul><li>SFP+ 1: OPNsense trunk</li><li>SFP+ 2: PoE switch</li><li>SFP+ 3 to 5: pve1, pve2, NAS</li><li>SFP+ 8: spare</li></ul>"
          ],
          "mac": "02:00:5E:10:00:03",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "pve1": {
          "shape": "server",
          "name": "pve1",
          "ip": "10.10.20.11",
          "role": "Proxmox VE",
          "tags": [
            "proxmox",
            "cluster"
          ],
          "notes": [
            "<h3>Proxmox node pve1</h3><ul><li>Ryzen 7, 64 GB ECC, 2 x 1 TB NVMe ZFS mirror</li><li>Dual 10GbE: vmbr0 VLAN aware bridge</li><li>Clustered with pve2, QDevice runs on the NAS</li></ul><pre><code>pvecm status\nQuorate: Yes\nNodes: 2 plus QDevice\nTotal votes: 3</code></pre>"
          ],
          "mac": "02:00:5E:20:00:11",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": "grp-cluster",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "pve2": {
          "shape": "server",
          "name": "pve2",
          "ip": "10.10.20.12",
          "role": "Proxmox VE",
          "tags": [
            "proxmox",
            "cluster"
          ],
          "notes": [
            "Second cluster node. Mini PC, 32 GB RAM, 10GbE through a Thunderbolt adapter."
          ],
          "mac": "02:00:5E:20:00:12",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": "grp-cluster",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "nas": {
          "shape": "nas",
          "name": "NAS",
          "ip": "10.10.20.20",
          "role": "TrueNAS, 4 x 12 TB RAIDZ1",
          "tags": [
            "storage",
            "nfs",
            "smb"
          ],
          "notes": [
            "<h3>Backups</h3><ol><li>Proxmox Backup Server pulls every VM at 01:00</li><li>NAS snapshots every hour, kept for 48 hours</li><li>Offsite sync at 03:00, encrypted before upload</li></ol><p><b>Rule:</b> three copies, two media, one offsite.</p>"
          ],
          "mac": "02:00:5E:20:00:20",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "haos": {
          "shape": "vm",
          "name": "Home Assistant",
          "ip": "10.10.20.30",
          "role": "VM",
          "tags": [
            "automation"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "pve1",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "docker": {
          "shape": "docker",
          "name": "Docker Host",
          "ip": "10.10.20.31",
          "role": "VM",
          "tags": [
            "containers"
          ],
          "notes": [
            "<h3>Containers</h3><ul><li>Jellyfin</li><li>Immich</li><li>Vaultwarden</li><li>Uptime Kuma</li></ul>"
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "pve1",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "adguard": {
          "shape": "container",
          "name": "AdGuard Home",
          "ip": "10.10.20.53",
          "role": "LXC, DNS",
          "tags": [
            "dns"
          ],
          "notes": [
            "Primary DNS for every VLAN. Upstream DNS over TLS. Local zone lab.home.arpa."
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "",
          "hostedOn": "pve2",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "caddy": {
          "shape": "container",
          "name": "Reverse Proxy",
          "ip": "10.10.20.80",
          "role": "LXC, Caddy",
          "tags": [
            "proxy",
            "tls"
          ],
          "notes": [
            "Wildcard certificate for *.lab.home.arpa. Only reachable from LAN and WireGuard."
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "",
          "hostedOn": "pve2",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "pbs": {
          "shape": "vm",
          "name": "Backup Server",
          "ip": "10.10.20.40",
          "role": "Proxmox Backup Server",
          "tags": [
            "backup"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "",
          "hostedOn": "pve2",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "poe": {
          "shape": "switch",
          "name": "PoE Switch",
          "ip": "10.10.10.3",
          "role": "16 port 2.5GbE PoE",
          "tags": [
            "poe",
            "access"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "ap1": {
          "shape": "access-point",
          "name": "AP Living Room",
          "ip": "10.10.10.21",
          "role": "Wi Fi 7 AP",
          "tags": [
            "wifi"
          ],
          "notes": [
            "SSIDs: Willow (VLAN 10 and 20 by key), Willow IoT (VLAN 30), Willow Guest (VLAN 40)."
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "kvm": {
          "shape": "pi",
          "name": "PiKVM",
          "ip": "10.10.10.5",
          "role": "Out of band console",
          "tags": [
            "oob"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "ap2": {
          "shape": "access-point",
          "name": "AP Office",
          "ip": "10.10.10.22",
          "role": "Wi Fi 7 AP",
          "tags": [
            "wifi"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "zigbee": {
          "shape": "hub",
          "name": "Zigbee Hub",
          "ip": "10.10.30.10",
          "role": "Ethernet coordinator",
          "tags": [
            "zigbee"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "doorbell": {
          "shape": "doorbell",
          "name": "Doorbell",
          "ip": "10.10.30.20",
          "role": "RTSP camera",
          "tags": [
            "camera"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "tv": {
          "shape": "smart-tv",
          "name": "Living Room TV",
          "ip": "10.10.30.30",
          "role": "",
          "tags": [
            "media"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "thermo": {
          "shape": "thermostat",
          "name": "Thermostat",
          "ip": "10.10.30.40",
          "role": "",
          "tags": [
            "climate"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "guest1": {
          "shape": "laptop",
          "name": "Guest Laptop",
          "ip": "10.10.40.101",
          "role": "",
          "tags": [
            "guest"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "guest2": {
          "shape": "phone",
          "name": "Guest Phone",
          "ip": "10.10.40.102",
          "role": "",
          "tags": [
            "guest"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-net-22",
            "from": "internet",
            "to": "ont",
            "width": 5.8,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "2 Gbps fiber",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-23",
            "from": "ont",
            "to": "opnsense",
            "width": 5.8,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "2.5GbE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-24",
            "from": "opnsense",
            "to": "core",
            "width": 7,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10GbE trunk",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-25",
            "from": "wireguard",
            "to": "laptop",
            "width": 4.7,
            "color": "#a855f7",
            "direction": "both",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "WireGuard",
            "animate": true,
            "animationStyle": "dots",
            "animationSpeed": 1.5,
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-26",
            "from": "core",
            "to": "pve1",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "SFP+ 3",
            "toPort": "enp1s0",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10GbE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-27",
            "from": "core",
            "to": "pve2",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "SFP+ 4",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10GbE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-28",
            "from": "core",
            "to": "nas",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "SFP+ 5",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10GbE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-29",
            "from": "core",
            "to": "poe",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "10GbE trunk carrying VLAN 10, 30 and 40"
            ],
            "fromPort": "SFP+ 2",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-30",
            "from": "poe",
            "to": "ap1",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "2.5GbE PoE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-31",
            "from": "poe",
            "to": "ap2",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "2.5GbE PoE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-32",
            "from": "poe",
            "to": "kvm",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "1GbE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-33",
            "from": "ap1",
            "to": "zigbee",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "VLAN 30",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-34",
            "from": "ap1",
            "to": "doorbell",
            "width": 4.7,
            "color": "#94a3b8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "label": "VLAN 30",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-35",
            "from": "ap2",
            "to": "tv",
            "width": 4.7,
            "color": "#94a3b8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "label": "VLAN 30",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-36",
            "from": "ap2",
            "to": "thermo",
            "width": 4.7,
            "color": "#94a3b8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-37",
            "from": "pbs",
            "to": "nas",
            "width": 4.7,
            "color": "#f97316",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "NFS",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-net-38",
            "from": "nas",
            "to": "offsite",
            "width": 4.7,
            "color": "#f97316",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Nightly sync",
            "animate": true,
            "animationStyle": "arrows",
            "animationSpeed": 1.5,
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "internet": {
          "x": 1493,
          "y": 286
        },
        "ont": {
          "x": 1493,
          "y": 641
        },
        "opnsense": {
          "x": 1493,
          "y": 995
        },
        "wireguard": {
          "x": 2288,
          "y": 995
        },
        "laptop": {
          "x": 3110,
          "y": 995
        },
        "offsite": {
          "x": 547,
          "y": 995
        },
        "core": {
          "x": 1493,
          "y": 1323
        },
        "pve1": {
          "x": 369,
          "y": 1705
        },
        "pve2": {
          "x": 808,
          "y": 1705
        },
        "nas": {
          "x": 1246,
          "y": 1705
        },
        "haos": {
          "x": 260,
          "y": 2059
        },
        "docker": {
          "x": 506,
          "y": 2059
        },
        "adguard": {
          "x": 739,
          "y": 2059
        },
        "caddy": {
          "x": 972,
          "y": 2059
        },
        "pbs": {
          "x": 1246,
          "y": 2059
        },
        "poe": {
          "x": 1726,
          "y": 1705
        },
        "ap1": {
          "x": 2055,
          "y": 1705
        },
        "kvm": {
          "x": 1726,
          "y": 2059
        },
        "ap2": {
          "x": 2055,
          "y": 2059
        },
        "zigbee": {
          "x": 2480,
          "y": 1705
        },
        "doorbell": {
          "x": 2809,
          "y": 1705
        },
        "tv": {
          "x": 2480,
          "y": 2059
        },
        "thermo": {
          "x": 2809,
          "y": 2059
        },
        "guest1": {
          "x": 3247,
          "y": 1705
        },
        "guest2": {
          "x": 3576,
          "y": 1705
        }
      },
      "sizes": {
        "internet": 95,
        "ont": 71,
        "opnsense": 79,
        "wireguard": 65,
        "laptop": 68,
        "offsite": 71,
        "core": 76,
        "pve1": 74,
        "pve2": 74,
        "nas": 74,
        "haos": 55,
        "docker": 55,
        "adguard": 55,
        "caddy": 55,
        "pbs": 55,
        "poe": 68,
        "ap1": 63,
        "kvm": 57,
        "ap2": 63,
        "zigbee": 57,
        "doorbell": 57,
        "tv": 57,
        "thermo": 57,
        "guest1": 60,
        "guest2": 55
      },
      "styles": {
        "internet": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "ont": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "opnsense": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "wireguard": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "laptop": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "offsite": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "core": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pve1": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pve2": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "nas": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "haos": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "docker": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "adguard": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "caddy": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pbs": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "poe": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "ap1": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "kvm": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "ap2": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "zigbee": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "doorbell": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "tv": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "thermo": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "guest1": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "guest2": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        }
      },
      "legend": {
        "#22c55e": "WAN and internet",
        "#3b82f6": "10GbE backbone",
        "#14b8a6": "2.5GbE PoE",
        "#a855f7": "WireGuard tunnel",
        "#f97316": "Backup traffic",
        "#94a3b8": "Wireless clients"
      },
      "rects": {
        "list": [
          {
            "id": "rect-net-9",
            "x": 150,
            "y": 1486,
            "width": 1316,
            "height": 764,
            "color": "#3b82f6",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-net-12",
            "x": 1520,
            "y": 1486,
            "width": 713,
            "height": 764,
            "color": "#f59e0b",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-net-15",
            "x": 2288,
            "y": 1486,
            "width": 712,
            "height": 764,
            "color": "#10b981",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-net-18",
            "x": 3055,
            "y": 1486,
            "width": 713,
            "height": 764,
            "color": "#a855f7",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          }
        ]
      },
      "texts": {
        "list": [
          {
            "id": "text-net-1",
            "x": 177,
            "y": 273,
            "content": "Willow Creek Homelab",
            "fontSize": 63,
            "color": "#e2e8f0",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-2",
            "x": 177,
            "y": 341,
            "content": "Network overview with VLANs, Proxmox, storage and remote access",
            "fontSize": 27,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-3",
            "x": 177,
            "y": 395,
            "content": "Layers: Physical, Services, Security, Apps",
            "fontSize": 22,
            "color": "#64748b",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-4",
            "x": 2014,
            "y": 327,
            "content": "Published through the reverse proxy",
            "fontSize": 30,
            "color": "#93c5fd",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-5",
            "x": 2014,
            "y": 382,
            "content": "Jellyfin at media.lab.home.arpa\nImmich at photos.lab.home.arpa\nVaultwarden at vault.lab.home.arpa\nUptime Kuma at status.lab.home.arpa\nHome Assistant at ha.lab.home.arpa",
            "fontSize": 23,
            "color": "#cbd5e1",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-7",
            "x": 177,
            "y": 450,
            "content": "Recording: press play to watch Home Assistant live migrate to pve2 and back",
            "fontSize": 23,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "italic",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-8",
            "x": 2836,
            "y": 450,
            "content": "LAN and WireGuard only.\nNothing is port forwarded.\nDNS: AdGuard Home rewrites\n*.lab.home.arpa to 10.10.20.80",
            "fontSize": 23,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-10",
            "x": 183,
            "y": 1549,
            "content": "Servers  VLAN 20",
            "fontSize": 41,
            "color": "#3b82f6",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-11",
            "x": 183,
            "y": 1601,
            "content": "10.10.20.0/24  Proxmox cluster, storage, core services",
            "fontSize": 27,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-13",
            "x": 1553,
            "y": 1549,
            "content": "Mgmt  VLAN 10",
            "fontSize": 41,
            "color": "#f59e0b",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-14",
            "x": 1553,
            "y": 1601,
            "content": "10.10.10.0/24  switches, APs, out of band",
            "fontSize": 27,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-16",
            "x": 2321,
            "y": 1549,
            "content": "IoT  VLAN 30",
            "fontSize": 41,
            "color": "#10b981",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-17",
            "x": 2321,
            "y": 1601,
            "content": "10.10.30.0/24  internet only, no LAN access",
            "fontSize": 27,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-19",
            "x": 3088,
            "y": 1549,
            "content": "Guest  VLAN 40",
            "fontSize": 41,
            "color": "#a855f7",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-20",
            "x": 3088,
            "y": 1601,
            "content": "10.10.40.0/24  client isolation on",
            "fontSize": 27,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-net-21",
            "x": 3110,
            "y": 2032,
            "content": "Guest SSID is broadcast by both APs.\nInternet only, 50 Mbps per client,\nportal disabled.",
            "fontSize": 23,
            "color": "#c4b5fd",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          }
        ]
      },
      "images": {
        "list": [
          {
            "id": "img-net-6",
            "name": "Lab badge",
            "x": 3207.5,
            "y": 150.5,
            "width": 641,
            "height": 229,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMjAwIiB2aWV3Qm94PSIwIDAgNTYwIDIwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIxOTYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMDAiIGN5PSIxMDAiIHI9IjY0IiBmaWxsPSIjMzhiZGY4IiBvcGFjaXR5PSIwLjE4IiBzdHJva2U9IiMzOGJkZjgiIHN0cm9rZS13aWR0aD0iNiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTI0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iNjgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiMzOGJkZjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiPlc8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSI5NiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjQwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5Ij5XaWxsb3cgQ3JlZWsgTGFiPC90ZXh0Pjx0ZXh0IHg9IjE5MCIgeT0iMTQyIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjQiIGZpbGw9IiM5NGEzYjgiPlNpbmNlIDIwMTksIDIyIHNlcnZpY2VzPC90ZXh0Pjwvc3ZnPg==",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "Printed on the rack door and the label maker tape."
            ],
            "baseWidth": 641,
            "baseHeight": 229
          }
        ]
      },
      "pageState": {
        "title": "Willow Creek Homelab",
        "background": "",
        "topbarBg": "rgba(9, 12, 20, 0.9)",
        "topbarBorder": "#1f2533",
        "panel": "#0b0e13",
        "panelAlt": "#10141b",
        "accent": "#4fd1c5",
        "sidebarBg": "#10141b",
        "btnBg": "#0b0e13",
        "btnText": "#e2e8f0",
        "tagFill": "#1e293b",
        "tagText": "#e2e8f0",
        "tagBorder": "#475569",
        "inputBg": "#0b0e13",
        "inputText": "#e2e8f0",
        "inputBorder": "#1f2937",
        "inputFont": "Inter, system-ui, sans-serif",
        "inputFontSize": 14,
        "toolbarBg": "#0f172a",
        "toolbarBorder": "#1f2937",
        "toolbarText": "#94a3b8",
        "toolbarBtnBg": "#0b0e13",
        "toolbarBtnText": "#e2e8f0",
        "minimapDots": "#94a3b8",
        "canvasHintEnabled": true,
        "canvasHintText": "",
        "canvasHintBg": "#0f172a",
        "canvasHintColor": "#94a3b8",
        "danger": "#f56565",
        "textMain": "#e2e8f0",
        "textSoft": "#94a3b8",
        "topbarHeight": 52,
        "sidebarWidth": 350,
        "mobileFooterHeight": 40,
        "sidebarCollapsed": false,
        "nodeFill": "#1e293b",
        "nodeStroke": "#475569",
        "nodeTitle": "#e2e8f0",
        "nodeSub": "#94a3b8",
        "nodeTitleSize": 18,
        "nodeSubSize": 13,
        "nodeFont": "Inter, system-ui, sans-serif",
        "defaultEdge": "#475569",
        "selectionHandle": "#f59e0b",
        "selectionHandleSize": 8,
        "groupIndicator": "#4fd1c5",
        "canvasGradientTop": "#1e2532",
        "canvasGradientBottom": "#050608",
        "canvasBorder": "#475569",
        "canvasGrid": "#475569",
        "canvasGridSize": 50,
        "canvasGridEnabled": true,
        "rackFrameFill": "#0f172a",
        "rackGridEnabled": true,
        "rackFrameStroke": "#4fd1c5",
        "rackLineColor": "#475569",
        "rackTextColor": "#4fd1c5",
        "viewOnly": false,
        "defaultEdgeRouting": "straight",
        "animateConnections": false,
        "animationStyle": "arrows",
        "animationDirection": "all",
        "animationSpeed": 1.5,
        "mappingMode": "network",
        "canvasTemplate": "grid",
        "motionTrailsEnabled": true,
        "motionTrailLength": 8,
        "motionTrailStyle": "solid",
        "motionTrailArrow": true,
        "showPortLabels": true,
        "snapToGrid": true,
        "canvasWidth": 4000,
        "canvasHeight": 2400,
        "layerNames": {
          "layer1": "Physical",
          "layer2": "Services",
          "layer3": "Security",
          "layer4": "Apps"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "autoPingEnabled": false,
        "autoPingInterval": 60
      },
      "k": 1.3636363636363635
    },
    {
      "id": "tab-homelab-rack",
      "name": "Rack",
      "nodes": {
        "rack-main": {
          "shape": "server",
          "name": "Main Rack 20U",
          "ip": "",
          "role": "rack",
          "tags": [
            "rack"
          ],
          "notes": [
            "<h3>Main rack</h3><ul><li>20U, 600 mm deep</li><li>Front and rear devices share units where they fit</li><li>Servers and the NAS are full depth</li><li>Vertical PDU on the right rail uses no rack units</li></ul>"
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": true,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackCapacity": "20",
          "rackFaceView": "split"
        },
        "rack-mini": {
          "shape": "server",
          "name": "Mini Rack 10 inch",
          "ip": "",
          "role": "rack",
          "tags": [
            "rack",
            "10 inch"
          ],
          "notes": [
            "8U 10 inch rack on the desk. Units are numbered from the top like the printed rails."
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": true,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackCapacity": "8",
          "rackNumbering": "top"
        },
        "rk-patch": {
          "shape": "patch-panel",
          "name": "Patch Panel 24",
          "ip": "Cat6A keystone",
          "role": "",
          "tags": [
            "cabling"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "20",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-core": {
          "shape": "switch",
          "name": "Core Switch",
          "ip": "10.10.10.2",
          "role": "8 x 10G SFP+",
          "tags": [
            "core",
            "10g"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "19",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-poe": {
          "shape": "switch",
          "name": "PoE Switch",
          "ip": "10.10.10.3",
          "role": "16 x 2.5GbE PoE",
          "tags": [
            "poe"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "18",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-ont": {
          "shape": "rack-shelf",
          "name": "Fiber ONT Shelf",
          "ip": "Bridge mode",
          "role": "",
          "tags": [
            "wan"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "18",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackFace": "rear"
        },
        "rk-cable": {
          "shape": "cable-management",
          "name": "Cable Manager",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "17",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-fw": {
          "shape": "firewall",
          "name": "OPNsense",
          "ip": "10.10.10.1",
          "role": "",
          "tags": [
            "firewall"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "16",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-blank": {
          "shape": "blank-panel",
          "name": "Blank Panel",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "14",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-pve1": {
          "shape": "server",
          "name": "pve1",
          "ip": "10.10.20.11",
          "role": "2U, full depth",
          "tags": [
            "proxmox"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "12",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackFullDepth": true
        },
        "rk-pve2": {
          "shape": "server",
          "name": "pve2",
          "ip": "10.10.20.12",
          "role": "2U, full depth",
          "tags": [
            "proxmox"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "10",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackFullDepth": true
        },
        "rk-nas": {
          "shape": "nas",
          "name": "NAS",
          "ip": "10.10.20.20",
          "role": "4U, 8 bay",
          "tags": [
            "storage"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "6",
          "uHeight": "4",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackFullDepth": true
        },
        "rk-kvm": {
          "shape": "kvm",
          "name": "PiKVM Shelf",
          "ip": "10.10.10.5",
          "role": "",
          "tags": [
            "oob"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "5",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "rk-rpdu": {
          "shape": "pdu",
          "name": "Rear PDU",
          "ip": "",
          "role": "8 outlet, switched",
          "tags": [
            "power"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "4",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackFace": "rear"
        },
        "rk-ups": {
          "shape": "ups",
          "name": "UPS 1500VA",
          "ip": "",
          "role": "Line interactive, 2U",
          "tags": [
            "power"
          ],
          "notes": [
            "Runtime about 18 minutes at 320 W. NUT server on the NAS shuts the cluster down at 30 percent."
          ],
          "mac": "",
          "rackUnit": "1",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackFullDepth": true
        },
        "rk-vpdu": {
          "shape": "pdu",
          "name": "Vertical PDU",
          "ip": "",
          "role": "0U side rail, 12 outlets",
          "tags": [
            "power",
            "0U"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-main",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          },
          "rackMount": "right"
        },
        "mr-patch": {
          "shape": "patch-panel",
          "name": "Mini Patch Panel",
          "ip": "12 port",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "8",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mr-switch": {
          "shape": "switch",
          "name": "Mini Switch",
          "ip": "10.10.10.4",
          "role": "8 x 2.5GbE, 2 x 10G",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "7",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mr-pc1": {
          "shape": "server",
          "name": "Mini PC 1",
          "ip": "10.10.20.61",
          "role": "k3s control plane",
          "tags": [
            "k3s"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "6",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mr-pc2": {
          "shape": "server",
          "name": "Mini PC 2",
          "ip": "10.10.20.62",
          "role": "k3s worker",
          "tags": [
            "k3s"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "5",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mr-pc3": {
          "shape": "server",
          "name": "Mini PC 3",
          "ip": "10.10.20.63",
          "role": "k3s worker",
          "tags": [
            "k3s"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "4",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mr-pi": {
          "shape": "pi",
          "name": "Pi Shelf",
          "ip": "10.10.10.6",
          "role": "Pi 5, NUT and status page",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "3",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mr-ups": {
          "shape": "ups",
          "name": "Mini UPS",
          "ip": "",
          "role": "DC UPS, 2U",
          "tags": [
            "power"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "1",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rack-mini",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "x-internet": {
          "shape": "cloud",
          "name": "Internet",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "x-ap1": {
          "shape": "access-point",
          "name": "AP Living Room",
          "ip": "10.10.10.21",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "x-ap2": {
          "shape": "access-point",
          "name": "AP Office",
          "ip": "10.10.10.22",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "x-desk": {
          "shape": "pc",
          "name": "Office Desk",
          "ip": "10.10.20.100",
          "role": "Wall jack 12",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "x-cam": {
          "shape": "camera",
          "name": "Garage Camera",
          "ip": "10.10.30.21",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "x-laptop": {
          "shape": "laptop",
          "name": "Workbench Laptop",
          "ip": "10.10.20.101",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-rack-9",
            "from": "x-internet",
            "to": "rk-ont",
            "width": 6.3,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Fiber",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-10",
            "from": "rk-ont",
            "to": "rk-fw",
            "width": 5.1,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [
              "2.5GbE, LAN to igc0"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-11",
            "from": "rk-fw",
            "to": "rk-core",
            "width": 5.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "10GbE DAC, ix0 to SFP+ 1"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-12",
            "from": "rk-core",
            "to": "rk-pve1",
            "width": 5.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "10GbE DAC, SFP+ 3"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-13",
            "from": "rk-core",
            "to": "rk-pve2",
            "width": 5.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "10GbE DAC, SFP+ 4"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-14",
            "from": "rk-core",
            "to": "rk-nas",
            "width": 5.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "10GbE DAC, SFP+ 5"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-15",
            "from": "rk-core",
            "to": "rk-poe",
            "width": 5.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "10GbE, SFP+ 2"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-16",
            "from": "rk-poe",
            "to": "rk-patch",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [
              "Patch, 1 to 12"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-17",
            "from": "rk-patch",
            "to": "x-ap1",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "Port 3",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Cat6A drop 3",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-18",
            "from": "rk-patch",
            "to": "x-ap2",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "Port 7",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Cat6A drop 7",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-19",
            "from": "rk-patch",
            "to": "x-desk",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "Port 12",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Cat6A drop 12",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-20",
            "from": "rk-ups",
            "to": "rk-nas",
            "width": 5.1,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [
              "USB UPS signal"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-21",
            "from": "rk-core",
            "to": "mr-switch",
            "width": 6.3,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "SFP+ 6",
            "toPort": "SFP+ 1",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G fiber",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-22",
            "from": "mr-switch",
            "to": "mr-pc1",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [
              "2.5GbE"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-23",
            "from": "mr-switch",
            "to": "mr-pc2",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [
              "2.5GbE"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-24",
            "from": "mr-switch",
            "to": "mr-pc3",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [
              "2.5GbE"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-25",
            "from": "mr-switch",
            "to": "mr-pi",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [
              "1GbE"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-26",
            "from": "mr-patch",
            "to": "x-cam",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "Port 2",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "PoE injector",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-rack-27",
            "from": "mr-patch",
            "to": "x-laptop",
            "width": 5.1,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "Port 5",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Dock",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "rack-main": {
          "x": 1658,
          "y": 1287
        },
        "rack-mini": {
          "x": 2973,
          "y": 1287
        },
        "rk-patch": {
          "x": 1440,
          "y": 265
        },
        "rk-core": {
          "x": 1440,
          "y": 395
        },
        "rk-poe": {
          "x": 1440,
          "y": 525
        },
        "rk-ont": {
          "x": 2560,
          "y": 525
        },
        "rk-cable": {
          "x": 1440,
          "y": 655
        },
        "rk-fw": {
          "x": 1440,
          "y": 785
        },
        "rk-blank": {
          "x": 1440,
          "y": 980
        },
        "rk-pve1": {
          "x": 1440,
          "y": 1240
        },
        "rk-pve2": {
          "x": 1440,
          "y": 1500
        },
        "rk-nas": {
          "x": 1440,
          "y": 1890
        },
        "rk-kvm": {
          "x": 1440,
          "y": 2215
        },
        "rk-rpdu": {
          "x": 2560,
          "y": 2345
        },
        "rk-ups": {
          "x": 1440,
          "y": 2670
        },
        "rk-vpdu": {
          "x": 1850,
          "y": 200
        },
        "mr-patch": {
          "x": 2000,
          "y": 362.5
        },
        "mr-switch": {
          "x": 2000,
          "y": 687.5
        },
        "mr-pc1": {
          "x": 2000,
          "y": 1012.5
        },
        "mr-pc2": {
          "x": 2000,
          "y": 1337.5
        },
        "mr-pc3": {
          "x": 2000,
          "y": 1662.5
        },
        "mr-pi": {
          "x": 2000,
          "y": 1987.5
        },
        "mr-ups": {
          "x": 2000,
          "y": 2475
        },
        "x-internet": {
          "x": 1658,
          "y": 585
        },
        "x-ap1": {
          "x": 727,
          "y": 2006
        },
        "x-ap2": {
          "x": 1273,
          "y": 2006
        },
        "x-desk": {
          "x": 1818,
          "y": 2006
        },
        "x-cam": {
          "x": 2973,
          "y": 2006
        },
        "x-laptop": {
          "x": 3646,
          "y": 2006
        }
      },
      "sizes": {
        "rack-main": 273,
        "rack-mini": 241,
        "rk-patch": 26,
        "rk-core": 39,
        "rk-poe": 39,
        "rk-ont": 26,
        "rk-cable": 26,
        "rk-fw": 39,
        "rk-blank": 52,
        "rk-pve1": 78,
        "rk-pve2": 78,
        "rk-nas": 80,
        "rk-kvm": 26,
        "rk-rpdu": 39,
        "rk-ups": 78,
        "rk-vpdu": 39,
        "mr-patch": 65,
        "mr-switch": 80,
        "mr-pc1": 80,
        "mr-pc2": 80,
        "mr-pc3": 80,
        "mr-pi": 80,
        "mr-ups": 80,
        "x-internet": 106,
        "x-ap1": 74,
        "x-ap2": 74,
        "x-desk": 77,
        "x-cam": 71,
        "x-laptop": 74
      },
      "styles": {
        "rack-main": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "rack-mini": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "rk-patch": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 24,
            "subOffsetX": 185,
            "subOffsetY": -32
          }
        },
        "rk-core": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 37,
            "subOffsetX": 185,
            "subOffsetY": -45
          }
        },
        "rk-poe": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 37,
            "subOffsetX": 185,
            "subOffsetY": -45
          }
        },
        "rk-ont": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 24,
            "subOffsetX": 185,
            "subOffsetY": -32
          }
        },
        "rk-cable": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 24,
            "subOffsetX": 185,
            "subOffsetY": -32
          }
        },
        "rk-fw": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 37,
            "subOffsetX": 185,
            "subOffsetY": -45
          }
        },
        "rk-blank": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 50,
            "subOffsetX": 185,
            "subOffsetY": -58
          }
        },
        "rk-pve1": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 76,
            "subOffsetX": 185,
            "subOffsetY": -84
          }
        },
        "rk-pve2": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 76,
            "subOffsetX": 185,
            "subOffsetY": -84
          }
        },
        "rk-nas": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 78,
            "subOffsetX": 185,
            "subOffsetY": -86
          }
        },
        "rk-kvm": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 24,
            "subOffsetX": 185,
            "subOffsetY": -32
          }
        },
        "rk-rpdu": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 37,
            "subOffsetX": 185,
            "subOffsetY": -45
          }
        },
        "rk-ups": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 76,
            "subOffsetX": 185,
            "subOffsetY": -84
          }
        },
        "mr-patch": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 61,
            "subOffsetX": 200,
            "subOffsetY": -67
          }
        },
        "mr-switch": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82
          }
        },
        "mr-pc1": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82
          }
        },
        "mr-pc2": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82
          }
        },
        "mr-pc3": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82
          }
        },
        "mr-pi": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82
          }
        },
        "mr-ups": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82
          }
        },
        "x-internet": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "x-ap1": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "x-ap2": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "x-desk": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "x-cam": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        },
        "x-laptop": {
          "all": {
            "titleSize": 35,
            "subSize": 26
          }
        }
      },
      "legend": {
        "#22c55e": "WAN",
        "#3b82f6": "10GbE DAC",
        "#14b8a6": "Copper patch",
        "#f97316": "Power and UPS signal"
      },
      "rects": {
        "list": []
      },
      "texts": {
        "list": [
          {
            "id": "text-rack-1",
            "x": 150,
            "y": 225,
            "content": "Rack Room",
            "fontSize": 74,
            "color": "#e2e8f0",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-rack-2",
            "x": 150,
            "y": 307,
            "content": "A 20U main rack and an 8U 10 inch mini rack, both custom sizes",
            "fontSize": 32,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-rack-3",
            "x": 150,
            "y": 372,
            "content": "Select a rack and press Enter, or double click it, to open Rack View",
            "fontSize": 26,
            "color": "#64748b",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-rack-4",
            "x": 150,
            "y": 960,
            "content": "Main Rack 20U",
            "fontSize": 42,
            "color": "#4fd1c5",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-rack-5",
            "x": 150,
            "y": 1026,
            "content": "Side by side front and rear view\nFront: patch panel, core switch, PoE switch,\ncable manager, OPNsense, PiKVM\nFull depth: pve1, pve2, NAS, UPS\nRear: fiber ONT shelf, switched PDU\nRight rail: 0U vertical PDU",
            "fontSize": 29,
            "color": "#cbd5e1",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-rack-6",
            "x": 3390,
            "y": 960,
            "content": "Mini Rack 10 inch",
            "fontSize": 42,
            "color": "#4fd1c5",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-rack-8",
            "x": 3390,
            "y": 1026,
            "content": "8U, numbered top down\nPatch panel and 2.5GbE switch\nThree mini PCs running k3s\nPi shelf and a DC UPS",
            "fontSize": 29,
            "color": "#cbd5e1",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          }
        ]
      },
      "images": {
        "list": [
          {
            "id": "img-rack-7",
            "name": "Rack power draw",
            "x": 150,
            "y": 1325.5,
            "width": 962,
            "height": 529,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI2NDAiIGhlaWdodD0iMzc0IiB2aWV3Qm94PSIwIDAgNjQwIDM3NCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjYzNiIgaGVpZ2h0PSIzNzAiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48dGV4dCB4PSIzMiIgeT0iNTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2YxZjVmOSI+UmFjayBwb3dlciBkcmF3PC90ZXh0Pjx0ZXh0IHg9IjMyIiB5PSIxMTQiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMiIgZmlsbD0iI2NiZDVlMSI+cHZlMTwvdGV4dD48cmVjdCB4PSIyNTAiIHk9IjkyIiB3aWR0aD0iMzAwIiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iIzNiODJmNiIvPjx0ZXh0IHg9IjU2MiIgeT0iMTE0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjExOCBXPC90ZXh0Pjx0ZXh0IHg9IjMyIiB5PSIxNjYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMiIgZmlsbD0iI2NiZDVlMSI+TkFTPC90ZXh0PjxyZWN0IHg9IjI1MCIgeT0iMTQ0IiB3aWR0aD0iMTg4IiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iI2Y5NzMxNiIvPjx0ZXh0IHg9IjQ1MCIgeT0iMTY2IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjc0IFc8L3RleHQ+PHRleHQgeD0iMzIiIHk9IjIxOCIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjIyIiBmaWxsPSIjY2JkNWUxIj5wdmUyPC90ZXh0PjxyZWN0IHg9IjI1MCIgeT0iMTk2IiB3aWR0aD0iMTU1IiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iIzNiODJmNiIvPjx0ZXh0IHg9IjQxNyIgeT0iMjE4IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjYxIFc8L3RleHQ+PHRleHQgeD0iMzIiIHk9IjI3MCIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjIyIiBmaWxsPSIjY2JkNWUxIj5Td2l0Y2hlczwvdGV4dD48cmVjdCB4PSIyNTAiIHk9IjI0OCIgd2lkdGg9Ijk3IiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iIzE0YjhhNiIvPjx0ZXh0IHg9IjM1OSIgeT0iMjcwIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjM4IFc8L3RleHQ+PHRleHQgeD0iMzIiIHk9IjMyMiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjIyIiBmaWxsPSIjY2JkNWUxIj5NaW5pIHJhY2s8L3RleHQ+PHJlY3QgeD0iMjUwIiB5PSIzMDAiIHdpZHRoPSIxMzIiIGhlaWdodD0iMjgiIHJ4PSI2IiBmaWxsPSIjYTg1NWY3Ii8+PHRleHQgeD0iMzk0IiB5PSIzMjIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMCIgZmlsbD0iIzk0YTNiOCI+NTIgVzwvdGV4dD48L3N2Zz4=",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "Measured on the switched PDU over a normal week. Total idle is about 343 W."
            ],
            "baseWidth": 962,
            "baseHeight": 529
          }
        ]
      },
      "pageState": {
        "title": "Willow Creek Homelab",
        "background": "",
        "topbarBg": "rgba(9, 12, 20, 0.9)",
        "topbarBorder": "#1f2533",
        "panel": "#0b0e13",
        "panelAlt": "#10141b",
        "accent": "#4fd1c5",
        "sidebarBg": "#10141b",
        "btnBg": "#0b0e13",
        "btnText": "#e2e8f0",
        "tagFill": "#1e293b",
        "tagText": "#e2e8f0",
        "tagBorder": "#475569",
        "inputBg": "#0b0e13",
        "inputText": "#e2e8f0",
        "inputBorder": "#1f2937",
        "inputFont": "Inter, system-ui, sans-serif",
        "inputFontSize": 14,
        "toolbarBg": "#0f172a",
        "toolbarBorder": "#1f2937",
        "toolbarText": "#94a3b8",
        "toolbarBtnBg": "#0b0e13",
        "toolbarBtnText": "#e2e8f0",
        "minimapDots": "#94a3b8",
        "canvasHintEnabled": true,
        "canvasHintText": "",
        "canvasHintBg": "#0f172a",
        "canvasHintColor": "#94a3b8",
        "danger": "#f56565",
        "textMain": "#e2e8f0",
        "textSoft": "#94a3b8",
        "topbarHeight": 52,
        "sidebarWidth": 350,
        "mobileFooterHeight": 40,
        "sidebarCollapsed": false,
        "nodeFill": "#1e293b",
        "nodeStroke": "#475569",
        "nodeTitle": "#e2e8f0",
        "nodeSub": "#94a3b8",
        "nodeTitleSize": 18,
        "nodeSubSize": 13,
        "nodeFont": "Inter, system-ui, sans-serif",
        "defaultEdge": "#475569",
        "selectionHandle": "#f59e0b",
        "selectionHandleSize": 8,
        "groupIndicator": "#4fd1c5",
        "canvasGradientTop": "#1e2532",
        "canvasGradientBottom": "#050608",
        "canvasBorder": "#475569",
        "canvasGrid": "#475569",
        "canvasGridSize": 50,
        "canvasGridEnabled": true,
        "rackFrameFill": "#0f172a",
        "rackGridEnabled": true,
        "rackFrameStroke": "#4fd1c5",
        "rackLineColor": "#475569",
        "rackTextColor": "#4fd1c5",
        "viewOnly": false,
        "defaultEdgeRouting": "straight",
        "animateConnections": false,
        "animationStyle": "arrows",
        "animationDirection": "all",
        "animationSpeed": 1.5,
        "mappingMode": "network",
        "canvasTemplate": "grid",
        "motionTrailsEnabled": true,
        "motionTrailLength": 8,
        "motionTrailStyle": "solid",
        "motionTrailArrow": true,
        "showPortLabels": true,
        "snapToGrid": true,
        "canvasWidth": 4000,
        "canvasHeight": 2300,
        "layerNames": {
          "layer1": "Physical",
          "layer2": "Services",
          "layer3": "Security",
          "layer4": "Apps"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "autoPingEnabled": false,
        "autoPingInterval": 60
      },
      "k": 1.6037449612067098
    },
    {
      "id": "tab-homelab-iot",
      "name": "Smart Home",
      "nodes": {
        "ha": {
          "shape": "hub",
          "name": "Home Assistant",
          "ip": "Home Assistant OS",
          "role": "VM on pve1",
          "tags": [
            "automation",
            "core"
          ],
          "notes": [
            "<h3>Automations</h3><ul><li><b>Good night:</b> locks the front door, turns off downstairs lights, arms cameras</li><li><b>Doorbell:</b> shows the camera on the TV and sends a phone alert</li><li><b>Leak:</b> closes the water valve and flashes the hallway light red</li><li><b>Away:</b> thermostat to eco, vacuum starts</li></ul><pre><code>trigger: state\nentity_id: binary_sensor.washer_leak\nto: \"on\"</code></pre>"
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mqtt": {
          "shape": "rounded-square",
          "name": "MQTT Broker",
          "ip": "Mosquitto 2",
          "role": "Container on the Docker host",
          "tags": [
            "mqtt"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "z2m": {
          "shape": "hub",
          "name": "Zigbee Hub",
          "ip": "SLZB 06 coordinator",
          "role": "Zigbee2MQTT",
          "tags": [
            "zigbee"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "z-motion": {
          "shape": "motion-sensor",
          "name": "Hall Motion",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "sensor"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "z-leak": {
          "shape": "sensor",
          "name": "Washer Leak",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "sensor",
            "safety"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "z-bulb": {
          "shape": "smart-bulb",
          "name": "Hall Lights",
          "ip": "Zigbee group",
          "role": "",
          "tags": [
            "lighting"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "z-valve": {
          "shape": "smart-plug",
          "name": "Water Valve",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "safety"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "speaker": {
          "shape": "smart-speaker",
          "name": "Kitchen Speaker",
          "ip": "Nest Hub",
          "role": "Thread border router",
          "tags": [
            "matter"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "t-lock": {
          "shape": "smart-lock",
          "name": "Front Door Lock",
          "ip": "Thread",
          "role": "",
          "tags": [
            "security"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "t-blind": {
          "shape": "smart-plug",
          "name": "Office Blinds",
          "ip": "Thread",
          "role": "",
          "tags": [
            "climate"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "t-plug": {
          "shape": "smart-plug",
          "name": "Desk Plug",
          "ip": "Matter",
          "role": "",
          "tags": [
            "energy"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "w-thermo": {
          "shape": "thermostat",
          "name": "Thermostat",
          "ip": "Ecobee Premium",
          "role": "",
          "tags": [
            "climate"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "w-door": {
          "shape": "doorbell",
          "name": "Doorbell",
          "ip": "Reolink Doorbell",
          "role": "",
          "tags": [
            "camera"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "w-vac": {
          "shape": "vacuum",
          "name": "Robot Vacuum",
          "ip": "Roborock S8",
          "role": "",
          "tags": [
            "cleaning"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "w-tv": {
          "shape": "smart-tv",
          "name": "Living Room TV",
          "ip": "LG C3",
          "role": "",
          "tags": [
            "media"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "iot-ap": {
          "shape": "access-point",
          "name": "AP Living Room",
          "ip": "U7 Pro",
          "role": "SSID Willow IoT",
          "tags": [
            "wifi"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "nvr": {
          "shape": "monitor",
          "name": "Frigate NVR",
          "ip": "Frigate 0.14",
          "role": "Container, Coral TPU",
          "tags": [
            "camera",
            "nvr"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer3",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": null,
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-iot-12",
            "from": "z2m",
            "to": "z-motion",
            "width": 5,
            "color": "#84cc16",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-13",
            "from": "z2m",
            "to": "z-leak",
            "width": 5,
            "color": "#84cc16",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-14",
            "from": "z2m",
            "to": "z-bulb",
            "width": 5,
            "color": "#84cc16",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-15",
            "from": "z2m",
            "to": "z-valve",
            "width": 5,
            "color": "#84cc16",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-16",
            "from": "speaker",
            "to": "t-lock",
            "width": 5,
            "color": "#c084fc",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-17",
            "from": "speaker",
            "to": "t-blind",
            "width": 5,
            "color": "#c084fc",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-18",
            "from": "speaker",
            "to": "t-plug",
            "width": 5,
            "color": "#c084fc",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-19",
            "from": "z2m",
            "to": "mqtt",
            "width": 5,
            "color": "#84cc16",
            "direction": "both",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "orthogonal",
            "label": "MQTT",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-20",
            "from": "mqtt",
            "to": "ha",
            "width": 5,
            "color": "#3b82f6",
            "direction": "both",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "1883",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-21",
            "from": "speaker",
            "to": "ha",
            "width": 5,
            "color": "#c084fc",
            "direction": "both",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Matter",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-22",
            "from": "iot-ap",
            "to": "w-thermo",
            "width": 5,
            "color": "#38bdf8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-23",
            "from": "iot-ap",
            "to": "w-vac",
            "width": 5,
            "color": "#38bdf8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-24",
            "from": "iot-ap",
            "to": "w-tv",
            "width": 5,
            "color": "#38bdf8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-25",
            "from": "iot-ap",
            "to": "w-door",
            "width": 5,
            "color": "#38bdf8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-26",
            "from": "iot-ap",
            "to": "ha",
            "width": 5,
            "color": "#38bdf8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "VLAN 30 to 20",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-27",
            "from": "w-door",
            "to": "nvr",
            "width": 5,
            "color": "#38bdf8",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "RTSP",
            "animate": true,
            "animationStyle": "dots",
            "animationSpeed": 1.5,
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-iot-28",
            "from": "nvr",
            "to": "ha",
            "width": 5,
            "color": "#3b82f6",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Events",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "ha": {
          "x": 2000,
          "y": 1668
        },
        "mqtt": {
          "x": 736,
          "y": 1668
        },
        "z2m": {
          "x": 736,
          "y": 698
        },
        "z-motion": {
          "x": 335,
          "y": 1037
        },
        "z-leak": {
          "x": 613,
          "y": 1037
        },
        "z-bulb": {
          "x": 890,
          "y": 1037
        },
        "z-valve": {
          "x": 1168,
          "y": 1037
        },
        "speaker": {
          "x": 2000,
          "y": 698
        },
        "t-lock": {
          "x": 1630,
          "y": 1037
        },
        "t-blind": {
          "x": 2000,
          "y": 1037
        },
        "t-plug": {
          "x": 2370,
          "y": 1037
        },
        "w-thermo": {
          "x": 2894,
          "y": 1037
        },
        "w-door": {
          "x": 3603,
          "y": 698
        },
        "w-vac": {
          "x": 3249,
          "y": 1037
        },
        "w-tv": {
          "x": 3603,
          "y": 1037
        },
        "iot-ap": {
          "x": 2987,
          "y": 698
        },
        "nvr": {
          "x": 3264,
          "y": 1668
        }
      },
      "sizes": {
        "ha": 108,
        "mqtt": 77,
        "z2m": 77,
        "z-motion": 62,
        "z-leak": 62,
        "z-bulb": 62,
        "z-valve": 62,
        "speaker": 77,
        "t-lock": 62,
        "t-blind": 62,
        "t-plug": 62,
        "w-thermo": 65,
        "w-door": 71,
        "w-vac": 65,
        "w-tv": 65,
        "iot-ap": 71,
        "nvr": 77
      },
      "styles": {
        "ha": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "mqtt": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "z2m": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "z-motion": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "z-leak": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "z-bulb": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "z-valve": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "speaker": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "t-lock": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "t-blind": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "t-plug": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "w-thermo": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "w-door": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "w-vac": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "w-tv": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "iot-ap": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        },
        "nvr": {
          "all": {
            "titleSize": 34,
            "subSize": 25
          }
        }
      },
      "legend": {
        "#84cc16": "Zigbee mesh",
        "#c084fc": "Thread and Matter",
        "#38bdf8": "Wi Fi, VLAN 30",
        "#3b82f6": "Wired"
      },
      "rects": {
        "list": [
          {
            "id": "rect-iot-3",
            "x": 150,
            "y": 452,
            "width": 1172,
            "height": 800,
            "color": "#84cc16",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-iot-6",
            "x": 1414,
            "y": 452,
            "width": 1172,
            "height": 800,
            "color": "#c084fc",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-iot-9",
            "x": 2678,
            "y": 452,
            "width": 1172,
            "height": 800,
            "color": "#38bdf8",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          }
        ]
      },
      "texts": {
        "list": [
          {
            "id": "text-iot-1",
            "x": 150,
            "y": 221,
            "content": "IoT and Smart Home",
            "fontSize": 71,
            "color": "#e2e8f0",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-2",
            "x": 150,
            "y": 298,
            "content": "Everything on VLAN 30, controlled by Home Assistant on pve1",
            "fontSize": 31,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-4",
            "x": 187,
            "y": 523,
            "content": "Zigbee",
            "fontSize": 46,
            "color": "#84cc16",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-5",
            "x": 187,
            "y": 581,
            "content": "Channel 25, 32 devices",
            "fontSize": 31,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-7",
            "x": 1451,
            "y": 523,
            "content": "Thread and Matter",
            "fontSize": 46,
            "color": "#c084fc",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-8",
            "x": 1451,
            "y": 581,
            "content": "Border router in the kitchen speaker",
            "fontSize": 31,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-10",
            "x": 2715,
            "y": 523,
            "content": "Wi Fi IoT",
            "fontSize": 46,
            "color": "#38bdf8",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-11",
            "x": 2715,
            "y": 581,
            "content": "SSID Willow IoT, 2.4 GHz only",
            "fontSize": 31,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-29",
            "x": 1013,
            "y": 1976,
            "content": "Automations",
            "fontSize": 37,
            "color": "#e2e8f0",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-30",
            "x": 1013,
            "y": 2038,
            "content": "Good night: lock the front door, lights off, arm cameras\nDoorbell: camera on the TV and a phone alert\nLeak: close the water valve, hall light flashes red\nAway: thermostat to eco and start the vacuum",
            "fontSize": 28,
            "color": "#cbd5e1",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-iot-31",
            "x": 2370,
            "y": 2038,
            "content": "Select Home Assistant to read the full automation notes.",
            "fontSize": 25,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          }
        ]
      },
      "images": {
        "list": []
      },
      "pageState": {
        "title": "Willow Creek Homelab",
        "background": "",
        "topbarBg": "rgba(9, 12, 20, 0.9)",
        "topbarBorder": "#1f2533",
        "panel": "#0b0e13",
        "panelAlt": "#10141b",
        "accent": "#4fd1c5",
        "sidebarBg": "#10141b",
        "btnBg": "#0b0e13",
        "btnText": "#e2e8f0",
        "tagFill": "#1e293b",
        "tagText": "#e2e8f0",
        "tagBorder": "#475569",
        "inputBg": "#0b0e13",
        "inputText": "#e2e8f0",
        "inputBorder": "#1f2937",
        "inputFont": "Inter, system-ui, sans-serif",
        "inputFontSize": 14,
        "toolbarBg": "#0f172a",
        "toolbarBorder": "#1f2937",
        "toolbarText": "#94a3b8",
        "toolbarBtnBg": "#0b0e13",
        "toolbarBtnText": "#e2e8f0",
        "minimapDots": "#94a3b8",
        "canvasHintEnabled": true,
        "canvasHintText": "",
        "canvasHintBg": "#0f172a",
        "canvasHintColor": "#94a3b8",
        "danger": "#f56565",
        "textMain": "#e2e8f0",
        "textSoft": "#94a3b8",
        "topbarHeight": 52,
        "sidebarWidth": 350,
        "mobileFooterHeight": 40,
        "sidebarCollapsed": false,
        "nodeFill": "#1e293b",
        "nodeStroke": "#475569",
        "nodeTitle": "#e2e8f0",
        "nodeSub": "#94a3b8",
        "nodeTitleSize": 18,
        "nodeSubSize": 13,
        "nodeFont": "Inter, system-ui, sans-serif",
        "defaultEdge": "#475569",
        "selectionHandle": "#f59e0b",
        "selectionHandleSize": 8,
        "groupIndicator": "#4fd1c5",
        "canvasGradientTop": "#1e2532",
        "canvasGradientBottom": "#050608",
        "canvasBorder": "#475569",
        "canvasGrid": "#475569",
        "canvasGridSize": 50,
        "canvasGridEnabled": true,
        "rackFrameFill": "#0f172a",
        "rackGridEnabled": true,
        "rackFrameStroke": "#4fd1c5",
        "rackLineColor": "#475569",
        "rackTextColor": "#4fd1c5",
        "viewOnly": false,
        "defaultEdgeRouting": "straight",
        "animateConnections": false,
        "animationStyle": "arrows",
        "animationDirection": "all",
        "animationSpeed": 1.5,
        "mappingMode": "smarthome",
        "canvasTemplate": "grid",
        "motionTrailsEnabled": true,
        "motionTrailLength": 8,
        "motionTrailStyle": "solid",
        "motionTrailArrow": true,
        "showPortLabels": true,
        "snapToGrid": true,
        "canvasWidth": 4000,
        "canvasHeight": 2300,
        "layerNames": {
          "layer1": "Devices",
          "layer2": "Services",
          "layer3": "Safety",
          "layer4": "Automations"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "autoPingEnabled": false,
        "autoPingInterval": 60
      },
      "k": 1.539764416044345
    }
  ],
  "currentTabIndex": 0,
  "encryptedSections": {
    "Lab conventions": {
      "encrypted": false,
      "data": "<h3>Lab conventions</h3><ul><li>Every device gets a DHCP reservation and a DNS name under lab.home.arpa</li><li>VLAN tags: 10 mgmt, 20 servers, 30 IoT, 40 guest, 99 WireGuard</li><li>Hostnames are lowercase, no numbers unless there is a pair</li><li>Nothing is port forwarded. Remote access is WireGuard only</li></ul><h4>Before changing anything</h4><ol><li>Take a Proxmox snapshot</li><li>Export the OPNsense config</li><li>Write it in the change log note</li></ol>"
    },
    "Change log": {
      "encrypted": false,
      "data": "<h3>Change log</h3><table><thead><tr><th>Date</th><th>Change</th></tr></thead><tbody><tr><td>12-1-26</td><td>Moved the NAS to RAIDZ1 with 4 x 12 TB</td></tr><tr><td>11-18-26</td><td>Added the 10 inch mini rack and the k3s nodes</td></tr><tr><td>11-2-26</td><td>Wi Fi 7 APs replaced the old mesh</td></tr><tr><td>10-9-26</td><td>WireGuard moved from a VM to OPNsense</td></tr></tbody></table>"
    },
    "Lab credentials": {
      "encrypted": true,
      "data": "ENCRYPTED:{\"v\":2,\"kdf\":\"PBKDF2-SHA256\",\"iter\":600000,\"salt\":\"4/BtwKjH0xrFW+Otkv6avA==\",\"iv\":\"M+/orF/+am3IEiac\",\"ct\":\"CLiInTBw+nQCkogxSaGljkdtsan51TGc3Hy3Eec4CE6PDw6JJSZZDqYoFJDefp4hR7wVOLn6qbR/yxOVPKIVMhS4s8j9YX3u5AvB3TiCDVU+UQg/YdA99L1KQO69yM64FjLeWcWOF5Fygi2mbDoxHGJeG7bGNRWCR8j3vpuYHOrHKatfOpc5z4T547CbVqLV8T5xvafg0E3U312itZ+XtE3fbko1J910ivy7O3p7Dd8AoXMdgxL9T1Wv6JKRNHhcZe0EdwqApQYk+DuVJXW2JSMBE847At7/wI9tsgY4/GZt1rU4xiO9YqrW2LJgsoxEftO+uA7oQINdtHxejh9lFNZXKtRpo+ynIdA3Yernkokv02Irou2RvDlOEfNKEidfFSG0xYe/FZG3wWbbnz/31BihAjuP4xOOV/Lc6twoWgjW6mDksbQDwYd0Do1mbHrdpQ5KkgIce1wOMTM+gZRPc3k8U3RFsazTuVpei/Xj8pEtT6K7RPI5ho2vfoL8EADaSZgfAT7T/4rvu1aX24FyEmvhQKrEwfkPOlooAy3SJLyJOhlSpZGCSfbhF0HGuDOetl5X3S3gQsckiLYWnY/RwhPQt0Moc69jkSs/1GTlRs+n1oWr10pnDLogXMUTexR2VqFfak/2h3Jge5e0r2s=\"}"
    }
  },
  "auditLog": [
    {
      "timestamp": 1796682785706,
      "type": "export",
      "description": "Exported CSV: willow-creek-homelab.csv",
      "details": {},
      "tab": "Network"
    }
  ],
  "savedStyleSets": [],
  "recordings": [
    {
      "id": "rec-live-migration",
      "name": "Live migration: Home Assistant to pve2 and back",
      "created": "2026-12-07T12:00:00.000Z",
      "duration": 6200,
      "frames": [
        {
          "time": 0,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 100,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 200,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 300,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 400,
          "positions": {
            "haos": {
              "x": 265,
              "y": 2055
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 500,
          "positions": {
            "haos": {
              "x": 279,
              "y": 2042
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 600,
          "positions": {
            "haos": {
              "x": 302,
              "y": 2020
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 700,
          "positions": {
            "haos": {
              "x": 335,
              "y": 1989
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 800,
          "positions": {
            "haos": {
              "x": 376,
              "y": 1952
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 900,
          "positions": {
            "haos": {
              "x": 409,
              "y": 1921
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1000,
          "positions": {
            "haos": {
              "x": 432,
              "y": 1899
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1100,
          "positions": {
            "haos": {
              "x": 446,
              "y": 1886
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1200,
          "positions": {
            "haos": {
              "x": 451,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1300,
          "positions": {
            "haos": {
              "x": 457,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1400,
          "positions": {
            "haos": {
              "x": 474,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1500,
          "positions": {
            "haos": {
              "x": 503,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1600,
          "positions": {
            "haos": {
              "x": 543,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1700,
          "positions": {
            "haos": {
              "x": 594,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1800,
          "positions": {
            "haos": {
              "x": 657,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1900,
          "positions": {
            "haos": {
              "x": 720,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2000,
          "positions": {
            "haos": {
              "x": 771,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2100,
          "positions": {
            "haos": {
              "x": 812,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2200,
          "positions": {
            "haos": {
              "x": 840,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2300,
          "positions": {
            "haos": {
              "x": 857,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2400,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2500,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2600,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2700,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2800,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2900,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3000,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3100,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3200,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3300,
          "positions": {
            "haos": {
              "x": 863,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3400,
          "positions": {
            "haos": {
              "x": 857,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3500,
          "positions": {
            "haos": {
              "x": 840,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3600,
          "positions": {
            "haos": {
              "x": 812,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3700,
          "positions": {
            "haos": {
              "x": 771,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3800,
          "positions": {
            "haos": {
              "x": 720,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3900,
          "positions": {
            "haos": {
              "x": 657,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4000,
          "positions": {
            "haos": {
              "x": 594,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4100,
          "positions": {
            "haos": {
              "x": 543,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4200,
          "positions": {
            "haos": {
              "x": 503,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4300,
          "positions": {
            "haos": {
              "x": 474,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4400,
          "positions": {
            "haos": {
              "x": 457,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4500,
          "positions": {
            "haos": {
              "x": 451,
              "y": 1882
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4600,
          "positions": {
            "haos": {
              "x": 446,
              "y": 1886
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4700,
          "positions": {
            "haos": {
              "x": 432,
              "y": 1899
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4800,
          "positions": {
            "haos": {
              "x": 409,
              "y": 1921
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4900,
          "positions": {
            "haos": {
              "x": 376,
              "y": 1952
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5000,
          "positions": {
            "haos": {
              "x": 335,
              "y": 1989
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5100,
          "positions": {
            "haos": {
              "x": 302,
              "y": 2020
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5200,
          "positions": {
            "haos": {
              "x": 279,
              "y": 2042
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5300,
          "positions": {
            "haos": {
              "x": 265,
              "y": 2055
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5400,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5500,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5600,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5700,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5800,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5900,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6000,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6100,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6200,
          "positions": {
            "haos": {
              "x": 260,
              "y": 2059
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        }
      ]
    }
  ]
}
THEONEFILE_CONFIG-->

# Willow Creek Homelab

> Exported from The One File on 2026-12-07T22:33:05.720Z

## Legend

- #22c55e: WAN and internet
- #3b82f6: 10GbE backbone
- #14b8a6: 2.5GbE PoE
- #a855f7: WireGuard tunnel
- #f97316: Backup traffic
- #94a3b8: Wireless clients

## Layers

- layer1: Physical
- layer2: Services
- layer3: Security
- layer4: Apps

## Nodes

### internet
- **Name:** Internet
- **IP:** 
- **Role:** 
- **Shape:** cloud
- **Tags:** wan
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** true
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1493, 286
- **Size:** 95
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### ont
- **Name:** Fiber ONT
- **IP:** WAN 198.51.100.24
- **Role:** 
- **Shape:** gateway
- **Tags:** wan; isp
- **Layer:** layer1
- **MAC:** 02:00:5E:10:00:01
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** true
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1493, 641
- **Size:** 71
- **Notes:**
  - ISP owned ONT in bridge mode. Public address 198.51.100.24 handed to OPNsense by DHCP.
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### opnsense
- **Name:** OPNsense
- **IP:** 10.10.10.1
- **Role:** Firewall and router
- **Shape:** firewall
- **Tags:** core; firewall; dhcp
- **Layer:** layer3
- **MAC:** 02:00:5E:10:00:02
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1493, 995
- **Size:** 79
- **Notes:**
  - <h3>OPNsense edge firewall</h3><p>Fanless four port box. 2.5GbE WAN to the ONT, 10GbE trunk to the core switch with every VLAN tagged.</p><ul><li>DHCP and Unbound forwarding to AdGuard Home</li><li>Inter VLAN rules: IoT and Guest can only reach the internet</li><li>WireGuard on UDP 51820 for roaming devices</li><li>Nightly config backup to the NAS</li></ul><table><thead><tr><th>VLAN</th><th>Name</th><th>Subnet</th></tr></thead><tbody><tr><td>10</td><td>Mgmt</td><td>10.10.10.0/24</td></tr><tr><td>20</td><td>Servers</td><td>10.10.20.0/24</td></tr><tr><td>30</td><td>IoT</td><td>10.10.30.0/24</td></tr><tr><td>40</td><td>Guest</td><td>10.10.40.0/24</td></tr><tr><td>99</td><td>WireGuard</td><td>10.10.99.0/24</td></tr></tbody></table><pre><code>[Interface]<br>Address = 10.10.99.1/24<br>ListenPort = 51820<br><br>[Peer]<br># roaming laptop<br>AllowedIPs = 10.10.99.10/32</code></pre>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### wireguard
- **Name:** WireGuard
- **IP:** 10.10.99.1
- **Role:** VPN endpoint
- **Shape:** vpn
- **Tags:** vpn; remote access
- **Layer:** layer3
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** opnsense
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2288, 995
- **Size:** 65
- **Notes:**
  - Runs on OPNsense. Peers get 10.10.99.0/24 and DNS from AdGuard Home.
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### laptop
- **Name:** Roaming Laptop
- **IP:** 10.10.99.10
- **Role:** 
- **Shape:** laptop
- **Tags:** client; remote
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3110, 995
- **Size:** 68
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### offsite
- **Name:** Offsite Backup
- **IP:** Object storage bucket
- **Role:** 
- **Shape:** bucket
- **Tags:** backup; offsite
- **Layer:** layer2
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 547, 995
- **Size:** 71
- **Notes:**
  - Encrypted restic repository. 30 daily, 12 monthly snapshots.
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### core
- **Name:** Core Switch
- **IP:** 10.10.10.2
- **Role:** 8 port 10G SFP+
- **Shape:** switch
- **Tags:** core; 10g
- **Layer:** layer1
- **MAC:** 02:00:5E:10:00:03
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1493, 1323
- **Size:** 76
- **Notes:**
  - <h3>Port map</h3><ul><li>SFP+ 1: OPNsense trunk</li><li>SFP+ 2: PoE switch</li><li>SFP+ 3 to 5: pve1, pve2, NAS</li><li>SFP+ 8: spare</li></ul>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### pve1
- **Name:** pve1
- **IP:** 10.10.20.11
- **Role:** Proxmox VE
- **Shape:** server
- **Tags:** proxmox; cluster
- **Layer:** layer1
- **MAC:** 02:00:5E:20:00:11
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** grp-cluster
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 369, 1705
- **Size:** 74
- **Notes:**
  - <h3>Proxmox node pve1</h3><ul><li>Ryzen 7, 64 GB ECC, 2 x 1 TB NVMe ZFS mirror</li><li>Dual 10GbE: vmbr0 VLAN aware bridge</li><li>Clustered with pve2, QDevice runs on the NAS</li></ul><pre><code>pvecm status<br>Quorate: Yes<br>Nodes: 2 plus QDevice<br>Total votes: 3</code></pre>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### pve2
- **Name:** pve2
- **IP:** 10.10.20.12
- **Role:** Proxmox VE
- **Shape:** server
- **Tags:** proxmox; cluster
- **Layer:** layer1
- **MAC:** 02:00:5E:20:00:12
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** grp-cluster
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 808, 1705
- **Size:** 74
- **Notes:**
  - Second cluster node. Mini PC, 32 GB RAM, 10GbE through a Thunderbolt adapter.
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### nas
- **Name:** NAS
- **IP:** 10.10.20.20
- **Role:** TrueNAS, 4 x 12 TB RAIDZ1
- **Shape:** nas
- **Tags:** storage; nfs; smb
- **Layer:** layer1
- **MAC:** 02:00:5E:20:00:20
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1246, 1705
- **Size:** 74
- **Notes:**
  - <h3>Backups</h3><ol><li>Proxmox Backup Server pulls every VM at 01:00</li><li>NAS snapshots every hour, kept for 48 hours</li><li>Offsite sync at 03:00, encrypted before upload</li></ol><p><b>Rule:</b> three copies, two media, one offsite.</p>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### haos
- **Name:** Home Assistant
- **IP:** 10.10.20.30
- **Role:** VM
- **Shape:** vm
- **Tags:** automation
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** pve1
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 260, 2059
- **Size:** 55
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### docker
- **Name:** Docker Host
- **IP:** 10.10.20.31
- **Role:** VM
- **Shape:** docker
- **Tags:** containers
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** pve1
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 506, 2059
- **Size:** 55
- **Notes:**
  - <h3>Containers</h3><ul><li>Jellyfin</li><li>Immich</li><li>Vaultwarden</li><li>Uptime Kuma</li></ul>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### adguard
- **Name:** AdGuard Home
- **IP:** 10.10.20.53
- **Role:** LXC, DNS
- **Shape:** container
- **Tags:** dns
- **Layer:** layer2
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** pve2
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 739, 2059
- **Size:** 55
- **Notes:**
  - Primary DNS for every VLAN. Upstream DNS over TLS. Local zone lab.home.arpa.
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### caddy
- **Name:** Reverse Proxy
- **IP:** 10.10.20.80
- **Role:** LXC, Caddy
- **Shape:** container
- **Tags:** proxy; tls
- **Layer:** layer2
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** pve2
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 972, 2059
- **Size:** 55
- **Notes:**
  - Wildcard certificate for *.lab.home.arpa. Only reachable from LAN and WireGuard.
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### pbs
- **Name:** Backup Server
- **IP:** 10.10.20.40
- **Role:** Proxmox Backup Server
- **Shape:** vm
- **Tags:** backup
- **Layer:** layer2
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** pve2
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1246, 2059
- **Size:** 55
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### poe
- **Name:** PoE Switch
- **IP:** 10.10.10.3
- **Role:** 16 port 2.5GbE PoE
- **Shape:** switch
- **Tags:** poe; access
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1726, 1705
- **Size:** 68
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### ap1
- **Name:** AP Living Room
- **IP:** 10.10.10.21
- **Role:** Wi Fi 7 AP
- **Shape:** access-point
- **Tags:** wifi
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2055, 1705
- **Size:** 63
- **Notes:**
  - SSIDs: Willow (VLAN 10 and 20 by key), Willow IoT (VLAN 30), Willow Guest (VLAN 40).
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### kvm
- **Name:** PiKVM
- **IP:** 10.10.10.5
- **Role:** Out of band console
- **Shape:** pi
- **Tags:** oob
- **Layer:** layer3
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1726, 2059
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### ap2
- **Name:** AP Office
- **IP:** 10.10.10.22
- **Role:** Wi Fi 7 AP
- **Shape:** access-point
- **Tags:** wifi
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2055, 2059
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### zigbee
- **Name:** Zigbee Hub
- **IP:** 10.10.30.10
- **Role:** Ethernet coordinator
- **Shape:** hub
- **Tags:** zigbee
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2480, 1705
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### doorbell
- **Name:** Doorbell
- **IP:** 10.10.30.20
- **Role:** RTSP camera
- **Shape:** doorbell
- **Tags:** camera
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2809, 1705
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### tv
- **Name:** Living Room TV
- **IP:** 10.10.30.30
- **Role:** 
- **Shape:** smart-tv
- **Tags:** media
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2480, 2059
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### thermo
- **Name:** Thermostat
- **IP:** 10.10.30.40
- **Role:** 
- **Shape:** thermostat
- **Tags:** climate
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2809, 2059
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### guest1
- **Name:** Guest Laptop
- **IP:** 10.10.40.101
- **Role:** 
- **Shape:** laptop
- **Tags:** guest
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3247, 1705
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### guest2
- **Name:** Guest Phone
- **IP:** 10.10.40.102
- **Role:** 
- **Shape:** phone
- **Tags:** guest
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3576, 1705
- **Size:** 55
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

## Connections

- internet --> ont
  - **ID:** edge-net-22
  - **Label:** 2 Gbps fiber
  - **Color:** #22c55e
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- ont --> opnsense
  - **ID:** edge-net-23
  - **Label:** 2.5GbE
  - **Color:** #22c55e
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- opnsense --> core
  - **ID:** edge-net-24
  - **Label:** 10GbE trunk
  - **Color:** #3b82f6
  - **Width:** 7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- wireguard --> laptop
  - **ID:** edge-net-25
  - **Label:** WireGuard
  - **Color:** #a855f7
  - **Width:** 4.7
  - **Direction:** both
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed
  - **Animate:** true
  - **Animation Style:** dots
  - **Animation Speed:** 1.5

- core (SFP+ 3) --> pve1 (enp1s0)
  - **ID:** edge-net-26
  - **Label:** 10GbE
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core (SFP+ 4) --> pve2
  - **ID:** edge-net-27
  - **Label:** 10GbE
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core (SFP+ 5) --> nas
  - **ID:** edge-net-28
  - **Label:** 10GbE
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core (SFP+ 2) --> poe
  - **ID:** edge-net-29
  - **Label:** 
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid
  - **Notes:**
    - 10GbE trunk carrying VLAN 10, 30 and 40

- poe --> ap1
  - **ID:** edge-net-30
  - **Label:** 2.5GbE PoE
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- poe --> ap2
  - **ID:** edge-net-31
  - **Label:** 2.5GbE PoE
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- poe --> kvm
  - **ID:** edge-net-32
  - **Label:** 1GbE
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- ap1 --> zigbee
  - **ID:** edge-net-33
  - **Label:** VLAN 30
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- ap1 --> doorbell
  - **ID:** edge-net-34
  - **Label:** VLAN 30
  - **Color:** #94a3b8
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- ap2 --> tv
  - **ID:** edge-net-35
  - **Label:** VLAN 30
  - **Color:** #94a3b8
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- ap2 --> thermo
  - **ID:** edge-net-36
  - **Label:** 
  - **Color:** #94a3b8
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- pbs --> nas
  - **ID:** edge-net-37
  - **Label:** NFS
  - **Color:** #f97316
  - **Width:** 4.7
  - **Direction:** forward
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- nas --> offsite
  - **ID:** edge-net-38
  - **Label:** Nightly sync
  - **Color:** #f97316
  - **Width:** 4.7
  - **Direction:** forward
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed
  - **Animate:** true
  - **Animation Style:** arrows
  - **Animation Speed:** 1.5

## Zones

### rect-net-9
- **Position:** 150, 1486
- **Size:** 1316 x 764
- **Color:** #3b82f6
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-net-12
- **Position:** 1520, 1486
- **Size:** 713 x 764
- **Color:** #f59e0b
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-net-15
- **Position:** 2288, 1486
- **Size:** 712 x 764
- **Color:** #10b981
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-net-18
- **Position:** 3055, 1486
- **Size:** 713 x 764
- **Color:** #a855f7
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

## Text Labels

### text-net-1
- **Position:** 177, 273
- **Content:** Willow Creek Homelab
- **Font Size:** 63
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-2
- **Position:** 177, 341
- **Content:** Network overview with VLANs, Proxmox, storage and remote access
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-3
- **Position:** 177, 395
- **Content:** Layers: Physical, Services, Security, Apps
- **Font Size:** 22
- **Color:** #64748b
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-4
- **Position:** 2014, 327
- **Content:** Published through the reverse proxy
- **Font Size:** 30
- **Color:** #93c5fd
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-5
- **Position:** 2014, 382
- **Content:** Jellyfin at media.lab.home.arpa<br>Immich at photos.lab.home.arpa<br>Vaultwarden at vault.lab.home.arpa<br>Uptime Kuma at status.lab.home.arpa<br>Home Assistant at ha.lab.home.arpa
- **Font Size:** 23
- **Color:** #cbd5e1
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-7
- **Position:** 177, 450
- **Content:** Recording: press play to watch Home Assistant live migrate to pve2 and back
- **Font Size:** 23
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** italic
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-8
- **Position:** 2836, 450
- **Content:** LAN and WireGuard only.<br>Nothing is port forwarded.<br>DNS: AdGuard Home rewrites<br>*.lab.home.arpa to 10.10.20.80
- **Font Size:** 23
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-10
- **Position:** 183, 1549
- **Content:** Servers  VLAN 20
- **Font Size:** 41
- **Color:** #3b82f6
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-11
- **Position:** 183, 1601
- **Content:** 10.10.20.0/24  Proxmox cluster, storage, core services
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-13
- **Position:** 1553, 1549
- **Content:** Mgmt  VLAN 10
- **Font Size:** 41
- **Color:** #f59e0b
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-14
- **Position:** 1553, 1601
- **Content:** 10.10.10.0/24  switches, APs, out of band
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-16
- **Position:** 2321, 1549
- **Content:** IoT  VLAN 30
- **Font Size:** 41
- **Color:** #10b981
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-17
- **Position:** 2321, 1601
- **Content:** 10.10.30.0/24  internet only, no LAN access
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-19
- **Position:** 3088, 1549
- **Content:** Guest  VLAN 40
- **Font Size:** 41
- **Color:** #a855f7
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-20
- **Position:** 3088, 1601
- **Content:** 10.10.40.0/24  client isolation on
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-net-21
- **Position:** 3110, 2032
- **Content:** Guest SSID is broadcast by both APs.<br>Internet only, 50 Mbps per client,<br>portal disabled.
- **Font Size:** 23
- **Color:** #c4b5fd
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

## Images

### img-net-6
- **Position:** 3207.5, 150.5
- **Size:** 641 x 229
- **Name:** Lab badge
- **Opacity:** 1
- **Border:** none
- **Shadow:** none
- **Source:** data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMjAwIiB2aWV3Qm94PSIwIDAgNTYwIDIwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIxOTYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMDAiIGN5PSIxMDAiIHI9IjY0IiBmaWxsPSIjMzhiZGY4IiBvcGFjaXR5PSIwLjE4IiBzdHJva2U9IiMzOGJkZjgiIHN0cm9rZS13aWR0aD0iNiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTI0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iNjgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiMzOGJkZjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiPlc8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSI5NiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjQwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5Ij5XaWxsb3cgQ3JlZWsgTGFiPC90ZXh0Pjx0ZXh0IHg9IjE5MCIgeT0iMTQyIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjQiIGZpbGw9IiM5NGEzYjgiPlNpbmNlIDIwMTksIDIyIHNlcnZpY2VzPC90ZXh0Pjwvc3ZnPg==
- **Base Width:** 641
- **Base Height:** 229
- **Notes:**
  - Printed on the rack door and the label maker tape.

