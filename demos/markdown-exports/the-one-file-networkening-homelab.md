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
        "dhcp",
        {
          "type": "icon",
          "library": "selfhst",
          "name": "wireguard"
        }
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
        "enabled": true,
        "protocol": "https",
        "customUrl": "https://10.10.10.1",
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
        "enabled": true,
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
        "enabled": true,
        "protocol": "custom",
        "customUrl": "https://10.10.20.11:8006",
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
        "enabled": true,
        "protocol": "custom",
        "customUrl": "https://10.10.20.12:8006",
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
        "enabled": true,
        "protocol": "https",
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
        "enabled": true,
        "protocol": "custom",
        "customUrl": "http://10.10.20.30:8123",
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
        "containers",
        {
          "type": "icon",
          "library": "selfhst",
          "name": "jellyfin"
        },
        {
          "type": "icon",
          "library": "selfhst",
          "name": "immich"
        },
        {
          "type": "icon",
          "library": "selfhst",
          "name": "vaultwarden"
        }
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
        "enabled": true,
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
        "enabled": true,
        "protocol": "https",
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
        "enabled": true,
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
        "enabled": true,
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
        "enabled": true,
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
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "earth"
        }
      }
    },
    "ont": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "router-network"
        }
      }
    },
    "opnsense": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "wall-fire"
        }
      }
    },
    "wireguard": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "wireguard"
        }
      }
    },
    "laptop": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "laptop"
        }
      }
    },
    "offsite": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "cloud-upload"
        }
      }
    },
    "core": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "pve1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "proxmox"
        }
      }
    },
    "pve2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "proxmox"
        }
      }
    },
    "nas": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "truenas-scale"
        }
      }
    },
    "haos": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "home-assistant"
        }
      }
    },
    "docker": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "docker"
        }
      }
    },
    "adguard": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "adguard-home"
        }
      }
    },
    "caddy": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "caddy"
        }
      }
    },
    "pbs": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "proxmox"
        }
      }
    },
    "poe": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "ap1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "access-point"
        }
      }
    },
    "kvm": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "console"
        }
      }
    },
    "ap2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "access-point"
        }
      }
    },
    "zigbee": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "zigbee"
        }
      }
    },
    "doorbell": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "doorbell-video"
        }
      }
    },
    "tv": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "television"
        }
      }
    },
    "thermo": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "thermostat"
        }
      }
    },
    "guest1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "laptop"
        }
      }
    },
    "guest2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "cellphone"
        }
      }
    }
  },
  "iconCache": {
    "mdi-earth": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-earth\" viewBox=\"0 0 24 24\"><path d=\"M17.9,17.39C17.64,16.59 16.89,16 16,16H15V13A1,1 0 0,0 14,12H8V10H10A1,1 0 0,0 11,9V7H13A2,2 0 0,0 15,5V4.59C17.93,5.77 20,8.64 20,12C20,14.08 19.2,15.97 17.9,17.39M11,19.93C7.05,19.44 4,16.08 4,12C4,11.38 4.08,10.78 4.21,10.21L9,15V16A2,2 0 0,0 11,18M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12A10,10 0 0,0 12,2Z\"/></svg>",
    "mdi-router-network": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-router-network\" viewBox=\"0 0 24 24\"><path d=\"M5 9C3.9 9 3 9.9 3 11V15C3 16.11 3.9 17 5 17H11V19H10C9.45 19 9 19.45 9 20H2V22H9C9 22.55 9.45 23 10 23H14C14.55 23 15 22.55 15 22H22V20H15C15 19.45 14.55 19 14 19H13V17H19C20.11 17 21 16.11 21 15V11C21 9.9 20.11 9 19 9H5M6 12H8V14H6V12M9.5 12H11.5V14H9.5V12M13 12H15V14H13V12Z\"/></svg>",
    "mdi-wall-fire": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-wall-fire\" viewBox=\"0 0 24 24\"><path d=\"M22.14 15.34L22.12 15.35C22.35 15.63 22.55 15.94 22.7 16.27L22.79 16.46C23.5 18.15 23 20.1 21.69 21.32C20.5 22.41 18.84 22.7 17.3 22.5C15.84 22.32 14.5 21.4 13.73 20.13C13.5 19.74 13.3 19.3 13.2 18.85C13.07 18.5 13.03 18.12 13 17.75C12.91 16.15 13.55 14.45 14.76 13.45C14.21 14.66 14.34 16.17 15.15 17.22L15.26 17.35C15.4 17.47 15.57 17.5 15.73 17.44C15.88 17.38 16 17.23 16 17.07L15.93 16.83C15.05 14.5 15.79 11.8 17.66 10.27C18.17 9.85 18.8 9.47 19.46 9.3C18.78 10.66 19 12.44 20.09 13.5C20.55 14 21.11 14.29 21.58 14.73L22.14 15.34M19.86 20L19.85 19.97C20.3 19.58 20.55 18.91 20.53 18.31L20.5 18C20.3 17 19.43 16.66 18.87 15.93L18.44 15.15C18.22 15.65 18.2 16.12 18.29 16.66C18.39 17.23 18.61 17.72 18.5 18.31C18.34 18.96 17.83 19.61 16.94 19.82C17.44 20.31 18.25 20.7 19.06 20.42C19.32 20.35 19.65 20.16 19.86 20M3 16H11.06L11 17C11 18.41 11.36 19.73 12 20.88V21H3V16M2 10H8V15H2V10M9 10H15V10.07C13.17 11.13 11.79 12.9 11.25 15H9V10M3 4H11V9H3V4M12 4H21V9H12V4Z\"/></svg>",
    "selfhst-wireguard": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"wireguard\"><ellipse cx=\"255\" cy=\"256.4\" rx=\"250\" ry=\"252.4\" fill=\"#fff\"/><path d=\"m511.6 248.4S523.4 0 250.4 0C8.9 0 1.4 238.3 1.4 238.3S-34.1 512 255.9 512c278.3 0 255.7-263.6 255.7-263.6M174 161.6c51.2-31.3 116.7-12.2 141.2 34.9 4.6 8.9 5.2 22.7 2.3 32-10.2 32.4-34.2 50.5-67.1 58.2 9.7-8.3 17.4-17.7 19.9-30.8 2.6-12.5-.2-25.5-7.8-35.8-12-16.5-33.4-23-52.6-16-20.3 7.7-31.4 26.2-29.4 49 1.9 21.1 17.9 34.8 47.9 40-4.5 2.4-7.9 4.1-11.3 6-13.7 7.5-25.7 17.9-35.1 30.5-3 4.1-5.1 4.4-9.8 1.6-60.2-36.7-64.1-129.3 1.8-169.6m-45.2 227.9c-9.7 2.5-19.1 6.1-29 9.3 4.8-32.7 43.1-62.8 75.5-59.4-9.4 12.9-14.8 28.3-15.8 44.2-10.7 2.1-20.8 3.4-30.7 5.9M335 70.4c9.6.4 19.2.2 28.8.4 2.4.2 4.8.5 7.1 1-2.1 3.3-4.6 6.4-7.2 9.3-3.4 3.2-7.3 6.3-12.2 1.5-1.2-1.2-4-.9-6.1-.9-9.5-.1-19.1-.4-28.6-.1-8.3.3-16.5 1.1-24.6 2.5-1.5.3-3.8 5.3-3.1 7.2 1.6 4.4 4.1 9.3 7.6 12.1 13.2 10.4 27.3 19.8 40.5 30.1 12.9 10.1 24.9 21.1 32.2 36.3 9.5 19.8 9.8 40.5 5.7 61.4-6.9 34.8-24.5 63.6-53 84.5-11.5 8.4-25.7 13.2-38.8 19.3-11.6 5.3-23.5 9.9-35.1 15.2-20.9 9.5-32.7 32.2-29.2 55.8 3.2 21.6 22.2 39.7 43.9 43.4 26.1 4.5 53-12.5 59.4-39 7.2-29.8-9-56.5-39.4-64.5-1.3-.4-2.7-.7-5.5-1.4 8.1-3.6 15.1-6.2 21.6-9.8 11.3-6.2 22.4-12.8 33.2-19.7 3.2-2 4.9-2 7.7.3 20.9 18 33.3 40.5 36.8 68 5.8 45.5-15.8 87.4-56.4 108.8-62.9 33.2-139.9-4.6-153.8-74.3-11.9-59.7 30.3-113.9 81-124.4 21.8-4.5 41.8-13.6 57.3-30.4 10-10.8 14.9-20.1 16.5-24.4 3.1-7.9 4.7-16.2 4.6-24.7-.3-7.3-2-14.5-5.1-21.2-5.3-12.1-25.6-31.3-30.6-35.3L242.6 120c-1.7-1.4-3.6-1.3-7.7-1-4.9.3-17.4 1-22.8-.4 4.4-3.3 16.2-8.1 21.3-12-15.5-10.5-33.2-6.7-49.4-9.8 3.7-7 22.3-17.7 32.9-18.9-.6-5.9-1.6-11.8-2.9-17.6-.6-2.4-3.3-4.7-5.6-6-5.6-3.3-11.6-6-18-9.3 5.8-3.7 12.5-5.8 19.3-6 6.5-.2 13 .4 19.4 1.9 11.5 2.6 20.7.9 29.8-6.9-7.2-2.9-14.4-5.6-21.4-8.7q-10.3-4.6-20.1-10.5c18.1 2.5 35.7 9.3 54.2 6.8l.5-2.5-42.9-10c25.7-2.4 49.6-2.7 72.2 8.3 6.4 3.1 13 5.7 19.1 9.2 3 1.7 5 5.1 7.4 7.8 1.9 2.1 3.5 4.9 5.9 6.2 9 4.8 19 5 29.2 4.8l.2-3.4c10.2 3.2 21.7 15 21.7 23.6-16.5 0-33.1-.1-49.6.1-1.8 0-3.5 1.3-5.3 2 1.6.9 3.3 2.6 5 2.7m-21.3-24.5c-1.2.7-1.5 2.3-.8 3.5.1.2.3.4.5.6 1 1.8 3.4 2.5 5.2 1.4 1.6-.8 3.2-1.7 5.1-2.7-1.6-1.3-2.8-2.4-4.1-3.5-2.3-1.8-4.1-.7-5.9.7\" fill=\"#82201e\"/></svg>",
    "mdi-laptop": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-laptop\" viewBox=\"0 0 24 24\"><path d=\"M4,6H20V16H4M20,18A2,2 0 0,0 22,16V6C22,4.89 21.1,4 20,4H4C2.89,4 2,4.89 2,6V16A2,2 0 0,0 4,18H0V20H24V18H20Z\"/></svg>",
    "mdi-cloud-upload": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cloud-upload\" viewBox=\"0 0 24 24\"><path d=\"M11 20H6.5Q4.22 20 2.61 18.43 1 16.85 1 14.58 1 12.63 2.17 11.1 3.35 9.57 5.25 9.15 5.88 6.85 7.75 5.43 9.63 4 12 4 14.93 4 16.96 6.04 19 8.07 19 11 20.73 11.2 21.86 12.5 23 13.78 23 15.5 23 17.38 21.69 18.69 20.38 20 18.5 20H13V12.85L14.6 14.4L16 13L12 9L8 13L9.4 14.4L11 12.85Z\"/></svg>",
    "mdi-switch": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-switch\" viewBox=\"0 0 24 24\"><path d=\"M13,18H14A1,1 0 0,1 15,19H22V21H15A1,1 0 0,1 14,22H10A1,1 0 0,1 9,21H2V19H9A1,1 0 0,1 10,18H11V16H8A1,1 0 0,1 7,15V3A1,1 0 0,1 8,2H16A1,1 0 0,1 17,3V15A1,1 0 0,1 16,16H13V18M13,6H14V4H13V6M9,4V6H11V4H9M9,8V10H11V8H9M9,12V14H11V12H9Z\"/></svg>",
    "selfhst-proxmox": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"proxmox\"><path d=\"m137.9 34.1c-10.5 0-19.7 1.9-28.5 5.7-8.6 3.8-16.2 8.9-22.9 15.6l170 186.4L426.1 55.3c-6.7-6.7-14.3-11.8-23.4-15.6-8.3-3.8-18-5.7-28-5.7-10.5 0-20.5 2.2-29.4 6.2-9.2 4-16.7 10-23.7 17l-65.2 72.2-66-72.2c-6.7-7-14.3-12.9-23.7-17-8.3-4-18.3-6.1-28.8-6.1M256.4 270l-170 186.7c6.7 6.5 14.3 11.8 22.9 15.6 8.9 3.8 18.1 5.7 28 5.7 11 0 20.5-2.4 29.4-6.2 9.4-4.3 17.5-10 24.2-17l65.5-72.2 65.4 72.2c6.7 7 14.3 12.7 23.4 17 8.9 3.8 18.6 6.2 29.4 6.2 10 0 19.7-1.9 28-5.7 9.2-3.8 16.7-9.2 23.4-15.6z\" fill-rule=\"evenodd\"/><path d=\"m56 90.1c-10.8.3-21.3 2.4-30.7 6.5-9.7 4-18 9.7-25.3 16.7L129.8 256 0 398.5c7.3 7.3 15.6 12.9 25.3 17.2 9.4 4.3 19.9 6.2 30.7 6.7 11.6-.5 22.4-2.4 32.3-7.3q15-6.9 25.8-18.6l128-140.5-127.9-140.3c-7.8-7.5-16.2-13.7-26.1-18.6-10-4.6-20.5-6.7-32.1-7m399.7 0c-11.6.3-21.8 2.4-31.8 7-10 4.8-18.6 11-26.1 18.6L270.4 256l127.4 140.6q11.2 11.7 26.1 18.6c10 4.8 20.2 6.7 31.8 7.3 11.6-.5 21.5-2.4 31-6.7 10.2-4.3 18-10 25.3-17.2L382.5 256 512 113.3c-7.3-7-15.1-12.7-25.3-16.7-9.4-4.1-19.4-6.2-31-6.5\" fill=\"#e57000\" fill-rule=\"evenodd\"/></svg>",
    "selfhst-truenas-scale": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"truenas-scale\"><path d=\"m233.2 165.4c-11.5 6.7-21.2 12.7-21.3 13.4-.5 1.4 41.9 25.8 44.3 25.4 2.5-.4 44-23.9 44.1-25 0-1-43.5-26.1-45-26-.6 0-10.5 5.7-22.1 12.2M99.5 242.5c-17.7 10.3-21.7 12.9-20.3 14.1 2.2 2.1 42 24.9 43.4 24.9 1.3 0 41-22.7 43.4-24.9 1.1-1-3.5-4.2-20.2-13.8-12-6.9-22.4-12.7-23.1-12.8s-11.1 5.5-23.2 12.5m267.1-.3c-11.8 6.8-21.6 12.8-21.8 13.4-.2.5 9.7 6.7 22 13.6l22.2 12.7 21.7-12.4c12-6.9 22-12.9 22.6-13.4.7-.7-42.8-26.4-44.6-26.4-.3 0-10.2 5.6-22.1 12.5m-133.3 77.3c-11.5 6.6-21.3 12.4-21.8 12.9-.7.6 38.5 24.3 43.5 26.2 1.2.5 45.2-24.8 45.2-25.8-.1-1.2-42.6-25.4-44.5-25.4-.8 0-10.9 5.4-22.4 12.1\" fill=\"#adadad\"/><path d=\"m265.6 108.3V134l4.5 2.9c9.2 6 50.7 29.4 52 29.4 1.4 0 42.4-23.1 44.3-25 .7-.7-98.2-58.7-100.2-58.7-.4-.1-.6 11.5-.6 25.7m-132.8 76.8v26.2l27.4 15.8c15.2 8.7 28.1 15.8 28.9 15.8 1.3 0 39.5-21.3 43.4-24.3 1.6-1.2-4.9-5.4-40.8-26-23.4-13.5-46.3-26.6-50.8-29.1l-8.1-4.7zm266.8.1v26.3l26.4 15.2c14.6 8.4 27.5 15.6 28.6 15.8 1.8.5 47.5-24.5 46.4-25.4-.2-.2-89.2-51.2-100.5-57.7-.6-.2-.9 11.4-.9 25.8M.2 262l.4 26.4 55 31.7c30.3 17.4 55.4 31.6 55.9 31.6.6 0 .8-11.7.7-26l-.4-26-49.6-28.5c-27.3-15.8-52.5-30.3-56-32.2L0 235.4zm265.4-.1V287l3.4 2.3c1.8 1.2 14.6 8.9 28.6 16.8l25.4 14.6 22.2-12.8c17.6-10 21.9-13 20.7-14.1-2.1-2-97.9-56.8-99.2-56.8-.6-.1-1.1 10.6-1.1 24.9M133 339.4l.4 26.1 51.4 29.7c28.4 16.3 53.5 30.7 56 32.1l4.4 2.3v-52.3l-55.4-31.9c-30.5-17.5-55.9-31.8-56.3-31.8-.4-.2-.6 11.5-.5 25.8\" fill=\"#3793d3\"/><path d=\"m194.4 111.4c-27.6 15.8-50.4 28.9-50.6 29.1-.5.6 43.8 25.8 45.2 25.8.6 0 13.6-7.1 28.7-15.7l27.5-15.8v-26.1c0-14.5-.1-26.2-.4-26.2 0 0-22.8 13-50.4 28.9M60.8 188.2c-27.5 15.8-49.6 29.2-49 29.7 1.9 2 42.8 25 44.3 25 1.7 0 51-28 54.4-30.9 1.8-1.7 2-4.6 2-27.4 0-14-.4-25.5-.8-25.4-.7 0-23.5 13.1-50.9 29m267.2-.5c-27.2 15.8-49.5 29.1-49.5 29.6-.1.6 9.8 6.8 21.9 13.9l22 12.7 3.6-2.2c2-1.2 14.1-8.1 26.9-15.6 12.8-7.4 24-14 24.9-14.6 1.1-1 1.4-7.8 1.4-26.8 0-14.1-.4-25.6-.8-25.5-.6 0-23.2 12.8-50.4 28.5m127.4 79.9-55.8 32.1-.1 26c0 14.4.4 26.1.7 26.1.4 0 25.7-14.4 56.2-31.9l55.5-31.8v-26.2c0-14.4-.1-26.1-.4-26.1 0-.1-25.3 14.2-56.1 31.8m-261.2-2.3c-27 15.6-49.5 28.6-49.9 29-.2.4 9.7 6.5 22.1 13.6l22.7 12.9 28-15.9 28-16 .1-26.1c0-14.2-.4-26-.8-26-.6.1-23.1 12.9-50.2 28.5m130 78.4c-28.7 16.6-53.6 31.1-55.4 32.3l-3.2 2v25.7c0 14.1.2 25.7.6 25.7s25.7-14.4 56.2-31.9l55.6-32.1v-26c0-14.4-.4-26.1-.8-26-.6.1-24.4 13.8-53 30.3\" fill=\"#53bcea\"/></svg>",
    "selfhst-home-assistant": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"home-assistant\"><path d=\"m512 473.3c0 17.6-14.4 32-32 32H32c-17.6 0-32-14.4-32-32v-192c0-17.6 10.2-42.2 22.6-54.6L233.4 16c12.4-12.4 32.8-12.4 45.2 0l210.8 210.8c12.4 12.4 22.6 37 22.6 54.6z\" fill=\"#f2f4f9\"/><path d=\"m489.4 226.7L278.6 16c-12.4-12.4-32.8-12.4-45.2 0L22.6 226.7C10.2 239.1 0 263.7 0 281.3v192c0 17.6 14.4 32 32 32h196.8l-86.7-86.7c-4.5 1.5-9.2 2.4-14.2 2.4-24.1 0-43.7-19.6-43.7-43.7s19.6-43.7 43.7-43.7 43.7 19.6 43.7 43.7c0 5-.9 9.7-2.4 14.2l67.5 67.5V211.8c-14.5-7.1-24.5-22-24.5-39.2 0-24.1 19.6-43.7 43.7-43.7s43.7 19.6 43.7 43.7c0 17.2-10 32.1-24.5 39.2v173.4l67.1-67.1c-1.3-4.2-2-8.6-2-13.2 0-24.1 19.6-43.7 43.7-43.7s43.7 19.6 43.7 43.7-19.6 43.7-43.7 43.7c-5.3 0-10.4-1-15.1-2.8l-93.7 93.7v65.9H480c17.6 0 32-14.4 32-32v-192c0-17.6-10.2-42.2-22.6-54.7\" fill=\"#18bcf2\"/></svg>",
    "selfhst-docker": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"docker\"><path d=\"m501.4 212.3c-11.5-8-38-11-58.6-7-2.4-20-13.5-37.5-32.7-53l-11-8-7.7 11.5c-9.6 15-14.4 36-13 56 .5 7 2.9 19.5 10.1 30.5-6.7 4-20.7 9-38.9 9H2.3l-1 4c-3.4 20-3.4 82.5 36 130.5 29.8 36.5 74 55 132.1 55 125.9 0 219.1-60.5 262.8-170 17.3.5 54.3 0 73-37.5.5-1 1.4-3 4.8-10.5l1.9-4zM280 71.3h-52.8v50H280zm0 60h-52.8v50H280zm-62.5 0h-52.8v50h52.8zm-62.4 0h-52.8v50h52.8zm-62.5 60H39.8v50h52.8zm62.5 0h-52.8v50h52.8zm62.4 0h-52.8v50h52.8zm62.5 0h-52.8v50H280zm62.4 0h-52.8v50h52.8z\" fill=\"#2396ed\"/></svg>",
    "selfhst-adguard-home": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"adguard-home\"><path d=\"m505.8 58.8C428.2 18.4 334.1 0 256 0h-.3v511.8c-21.5-12.7-41.1-26-59.1-39.6 18 13.7 37.8 27 59.4 39.8C506.8 363.4 505.8 146 505.8 58.8\" fill=\"#68bc71\" fill-rule=\"evenodd\"/><path d=\"m255.7 511.8C5.2 363.3 6.2 146 6.2 58.8 83.7 18.4 177.7 0 255.7 0z\" fill=\"#67b279\" fill-rule=\"evenodd\"/><path d=\"m246.9 341.6 151-203.6c-11.1-8.9-20.8-2.6-26.1 2.2h-.2l-125.9 131-47.4-57.1c-22.6-26.2-53.4-6.2-60.6-.9z\" fill=\"#fff\" fill-rule=\"evenodd\"/></svg>",
    "selfhst-caddy": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"caddy\"><path d=\"m350.3 218.3h-20.1V168c0-44.9-36.6-81.5-81.5-81.5s-81.5 36.6-81.5 81.5v50.3h-20.1c-16.2 0-29.4 13.2-29.4 29.4v81.1H149v-79.3h199.5v133.6H213.8v31.1h136.5c16.2 0 29.4-13.2 29.4-29.4V247.7c0-16.2-13.2-29.4-29.4-29.4M198.4 168c0-27.8 22.6-50.3 50.3-50.3 27.8 0 50.3 22.6 50.3 50.3v50.3H198.4z\" fill=\"#22b638\"/><path d=\"m473.3 107.5c-8.8-1.3-17.7-.1-25.7 3.6-.8-.9-1.6-1.8-2.4-2.8-20.5-25.8-45.9-46.7-74.1-62.5-12-6.7-24.6-12.4-37.5-17.3-14.2-5.4-28.9-9.9-44-13.1-34.4-7.2-70.8-7.7-107.3.6-39.6 9.1-74.9 27-103.9 51.7-20.2 17.4-37.5 37.6-50.4 60.5-9.7 17.1-16.8 35.7-21.5 54.9-8.5 34.5-8.5 71.1-.9 107.7 1.8 8.6 3.9 17.3 6.6 25.9 4.4 17.9 10.8 34.7 18.6 50.5q7.5 15.3 16.8 29.1-1.2 4.4-1.8 9c-2.4 18.6 2.6 37.1 14.1 52.1S88 482 106.6 484.5c3.1.4 6.2.6 9.2.6 11.3 0 22.3-2.7 32.3-8 22.3 10.9 46.3 18.4 71.2 22.1 29.6 4.5 60.4 3.6 91.4-3.3 40.2-9.4 76-27.8 105.3-53 10.1-8.7 19.4-18.4 27.8-28.6 8.4-10.4 15.9-21.4 22.4-33.1 15.9-28.9 26.1-61 28.9-94.4 2.6-30.4-.9-61.7-10.6-92.5 3.7-1.6 7.1-3.7 10.3-6.2 9-7.2 14.8-17.4 16.6-28.6 3.9-24.9-13.3-48.2-38.1-52M110.2 456.9c-11.2-1.5-21.3-7.3-28.3-16.4s-10-20.3-8.6-31.6c1.5-11.2 7.3-21.3 16.4-28.3 7.6-5.9 16.7-8.9 26-8.9 1.8 0 3.7.1 5.5.4 15.5 2 28.7 12.5 34.4 27.3 2.5 6.6 3.4 13.7 2.5 20.6-1.5 11.2-7.3 21.3-16.4 28.3s-20.3 10.1-31.5 8.6m363-173c-5.3 29.7-16.1 57.7-31.5 83.1-6.1 10.1-12.9 19.9-20.3 29.1q-11.1 13.8-24 26.1c-25.4 24-56.2 43.1-91.9 54-28.3 8.9-56.9 12.2-84.8 10.3-22.5-1.5-44.4-6.3-65.2-13.9 1.1-.7 2.1-1.5 3.2-2.3 15-11.5 24.6-28.1 27.1-46.7 1.5-11.5.1-23.3-4.1-34.2-.7-1.7-1.4-3.4-2.2-5.1 3.8-3.4 8.7-7.8 14-12.8 21.7-20.4 50.2-49.1 50.2-49.1l-10-12.8s-34.8 20.7-59.8 36.9c-6.5 4.2-12.2 8-16.5 11-9.4-6.9-20.5-11.4-32.4-13-32.3-4.3-62.5 14.2-74.4 43-5.4-7.3-10.3-15-14.8-23-8.5-15.1-15.2-31.5-20.2-48.8-1.9-8.7-3.4-17.2-4.3-25.9-3.5-35.3 2.2-69.5 13.4-101.4 6-17.1 14-33.3 23.2-48.8C60 119 74.5 99.7 92 83c25.8-24.6 57-44.1 93.3-55.3 29.5-9.1 59.5-12.4 88.5-9.8 20.2 1.9 40 6.3 58.5 13.6 21 8.3 40.3 20.4 57.8 34.8 17.1 14.1 32 31 44.6 49.7.5.8 1 1.7 1.5 2.6-8 7.1-13.2 16.5-14.8 27.1-1.6 10.2.4 20.5 5.5 29.4-6 4.3-22.4 16-34.9 25.2-8.8 6.6-15.6 11.9-15.6 11.9l12.4 14.5s6.3-5.9 14.2-13.6c10.7-10.5 24.2-24.2 29.8-29.9 7 7.8 16.4 12.9 26.8 14.5 2.2.3 4.5.5 6.8.5q3.6 0 7.2-.6c5.3 29.4 4.6 58.4-.4 86.3m19.5-127.3c-1 6.6-4.4 12.5-9.7 16.7-5.8 4.7-13.4 6.7-20.6 5.6-7-1.1-13.1-4.8-17.4-10.6-4.2-5.8-6-12.8-4.9-19.7 1.1-7 4.8-13.1 10.6-17.4 4.7-3.4 10.1-5.2 15.7-5.2 1.3 0 2.7.1 4 .3 14.6 2.2 24.6 15.8 22.3 30.3\" fill=\"#1f88c0\" fill-rule=\"evenodd\"/></svg>",
    "mdi-access-point": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-access-point\" viewBox=\"0 0 24 24\"><path d=\"M4.93,4.93C3.12,6.74 2,9.24 2,12C2,14.76 3.12,17.26 4.93,19.07L6.34,17.66C4.89,16.22 4,14.22 4,12C4,9.79 4.89,7.78 6.34,6.34L4.93,4.93M19.07,4.93L17.66,6.34C19.11,7.78 20,9.79 20,12C20,14.22 19.11,16.22 17.66,17.66L19.07,19.07C20.88,17.26 22,14.76 22,12C22,9.24 20.88,6.74 19.07,4.93M7.76,7.76C6.67,8.85 6,10.35 6,12C6,13.65 6.67,15.15 7.76,16.24L9.17,14.83C8.45,14.11 8,13.11 8,12C8,10.89 8.45,9.89 9.17,9.17L7.76,7.76M16.24,7.76L14.83,9.17C15.55,9.89 16,10.89 16,12C16,13.11 15.55,14.11 14.83,14.83L16.24,16.24C17.33,15.15 18,13.65 18,12C18,10.35 17.33,8.85 16.24,7.76M12,10A2,2 0 0,0 10,12A2,2 0 0,0 12,14A2,2 0 0,0 14,12A2,2 0 0,0 12,10Z\"/></svg>",
    "mdi-console": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-console\" viewBox=\"0 0 24 24\"><path d=\"M20,19V7H4V19H20M20,3A2,2 0 0,1 22,5V19A2,2 0 0,1 20,21H4A2,2 0 0,1 2,19V5C2,3.89 2.9,3 4,3H20M13,17V15H18V17H13M9.58,13L5.57,9H8.4L11.7,12.3C12.09,12.69 12.09,13.33 11.7,13.72L8.42,17H5.59L9.58,13Z\"/></svg>",
    "mdi-zigbee": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-zigbee\" viewBox=\"0 0 24 24\"><path d=\"M4.06,6.15C3.97,6.17 3.88,6.22 3.8,6.28C2.66,7.9 2,9.87 2,12A10,10 0 0,0 12,22C15,22 17.68,20.68 19.5,18.6L17,18.85C14.25,19.15 11.45,19.19 8.66,18.96C7.95,18.94 7.24,18.76 6.59,18.45C5.73,18.06 5.15,17.23 5.07,16.29C5.06,16.13 5.12,16 5.23,15.87L7.42,13.6L15.03,5.7V5.6H10.84C8.57,5.64 6.31,5.82 4.06,6.15M20.17,17.5C20.26,17.47 20.35,17.44 20.43,17.39C21.42,15.83 22,14 22,12A10,10 0 0,0 12,2C9.22,2 6.7,3.13 4.89,4.97H5.17C8.28,4.57 11.43,4.47 14.56,4.65C15.5,4.64 16.45,4.82 17.33,5.17C18.25,5.53 18.89,6.38 19,7.37C19,7.53 18.93,7.7 18.82,7.82L9.71,17.19L9,17.95V18.06H13.14C15.5,18 17.84,17.81 20.17,17.5Z\"/></svg>",
    "mdi-doorbell-video": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-doorbell-video\" viewBox=\"0 0 24 24\"><path d=\"M14 15C14 16.11 13.11 17 12 17S10 16.11 10 15 10.9 13 12 13 14 13.9 14 15M18 4V20C18 21.1 17.11 22 16 22H8C6.9 22 6 21.11 6 20V4C6 2.9 6.9 2 8 2H16C17.11 2 18 2.9 18 4M10.5 7C10.5 7.83 11.17 8.5 12 8.5S13.5 7.83 13.5 7 12.83 5.5 12 5.5 10.5 6.17 10.5 7M16 10H8V20H16V10Z\"/></svg>",
    "mdi-television": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-television\" viewBox=\"0 0 24 24\"><path d=\"M21,17H3V5H21M21,3H3A2,2 0 0,0 1,5V17A2,2 0 0,0 3,19H8V21H16V19H21A2,2 0 0,0 23,17V5A2,2 0 0,0 21,3Z\"/></svg>",
    "mdi-thermostat": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-thermostat\" viewBox=\"0 0 24 24\"><path d=\"M16.95,16.95L14.83,14.83C15.55,14.1 16,13.1 16,12C16,11.26 15.79,10.57 15.43,10L17.6,7.81C18.5,9 19,10.43 19,12C19,13.93 18.22,15.68 16.95,16.95M12,5C13.57,5 15,5.5 16.19,6.4L14,8.56C13.43,8.21 12.74,8 12,8A4,4 0 0,0 8,12C8,13.1 8.45,14.1 9.17,14.83L7.05,16.95C5.78,15.68 5,13.93 5,12A7,7 0 0,1 12,5M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12C22,6.47 17.5,2 12,2Z\"/></svg>",
    "mdi-cellphone": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cellphone\" viewBox=\"0 0 24 24\"><path d=\"M17,19H7V5H17M17,1H7C5.89,1 5,1.89 5,3V21A2,2 0 0,0 7,23H17A2,2 0 0,0 19,21V3C19,1.89 18.1,1 17,1Z\"/></svg>",
    "selfhst-jellyfin": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"jellyfin\"><linearGradient id=\"jellyfin-a\" x1=\"97.5\" y1=\"205.9\" x2=\"522\" y2=\"451\" gradientUnits=\"userSpaceOnUse\"><stop offset=\"0\" stop-color=\"#aa5cc3\"/><stop offset=\"1\" stop-color=\"#00a4dc\"/></linearGradient><path d=\"m256 196.2c-22.4 0-94.8 131.3-83.8 153.4s156.8 21.9 167.7 0-61.3-153.4-83.9-153.4\" fill=\"url(#jellyfin-a)\"/><linearGradient id=\"jellyfin-b\" x1=\"94.2\" y1=\"211.6\" x2=\"518.7\" y2=\"456.7\" gradientUnits=\"userSpaceOnUse\"><stop offset=\"0\" stop-color=\"#aa5cc3\"/><stop offset=\"1\" stop-color=\"#00a4dc\"/></linearGradient><path d=\"m256 0C188.3 0-29.8 395.4 3.4 462.2s472.3 66 505.2 0S323.8 0 256 0m165.6 404.3c-21.6 43.2-309.3 43.8-331.1 0S211.7 101.4 256 101.4 443.2 361 421.6 404.3\" fill=\"url(#jellyfin-b)\"/></svg>",
    "selfhst-immich": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"immich\"><path d=\"m238.8 155.5c33.5 29.7 60.5 61.5 77.9 91.5 29.9-53.4 49.8-116.9 50.1-157.3v-.8c0-59.8-59.7-83.1-111.1-83.1S144.6 29 144.6 88.8V92c28.7 12.8 62.6 35.6 94.2 63.5\" fill=\"#fa2921\"/><path d=\"m55.9 318.6c21-23.3 53.1-48.6 89.4-69.9 38.6-22.7 77.2-38.6 111.1-45.8-41.6-44.9-95.8-83.5-134.1-96.2-.3-.1-.5-.2-.7-.2-57-18.7-97.6 30.9-113.5 79.8S-4.1 299.1 52.8 317.6c.8.2 1.8.6 3.1 1\" fill=\"#ed79b5\"/><path d=\"m503.9 185.4c-15.9-48.8-56.5-98.4-113.4-79.9-.8.3-1.8.6-3.1 1-3.3 31.2-14.4 70.5-31.2 109.1-17.9 41.1-39.8 76.6-62.9 102.4 60 11.9 126.5 11.3 165.1-1 .3-.1.5-.2.7-.2 57-18.6 60.6-82.5 44.8-131.4\" fill=\"#ffb400\"/><path d=\"m205 366.3c-9.7-43.7-12.8-85.3-9.3-119.8-55.5 25.7-109 65.3-133 97.8-.2.2-.3.4-.5.6-35.2 48.4-.6 102.3 41 132.5s103.5 46.4 138.7-1.9c.5-.7 1.1-1.5 1.9-2.6-15.6-27.1-29.7-65.5-38.8-106.6\" fill=\"#1e83f7\"/><path d=\"m448.8 341.9c-30.7 6.5-71.5 8.1-113.4 4-44.6-4.3-85.1-14.2-116.8-28.2 7.2 60.8 28.4 123.8 51.9 156.7.2.2.3.4.5.6 35.2 48.4 97.1 32.2 138.7 1.9 41.6-30.2 76.2-84.1 41-132.5-.5-.6-1.1-1.4-1.9-2.5\" fill=\"#18c249\"/></svg>",
    "selfhst-vaultwarden": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"vaultwarden\"><path d=\"m508.4 249.7-21.6-13c-.2-2.3-.4-4.6-.7-6.9l18.7-17c1.9-1.7 2.8-4.3 2.3-6.8s-2.3-4.6-4.7-5.5l-23.7-8.5c-.6-2.2-1.3-4.4-2-6.6l15-20.3c1.5-2.1 1.9-4.8.9-7.2s-3.1-4.1-5.7-4.4l-25-3.7c-1.1-2-2.1-4-3.3-6l10.8-22.9c1.1-2.3.9-5.1-.5-7.2s-3.9-3.4-6.4-3.2l-25.3 1.2c-1.4-1.8-2.8-3.5-4.3-5.2l6.2-24.6c.6-2.5-.1-5.1-1.9-6.9s-4.5-2.6-6.9-1.9l-24.6 6.2c-1.7-1.5-3.5-2.9-5.2-4.3l1.2-25.3c.1-2.6-1.1-5-3.2-6.4s-4.9-1.6-7.2-.5l-22.9 10.8-6-3.3-3.7-25c-.4-2.5-2.1-4.7-4.4-5.7-2.4-1-5.1-.7-7.2.9l-20.3 15c-2.2-.7-4.4-1.4-6.6-2l-8.5-23.7c-.9-2.4-2.9-4.2-5.5-4.7-2.5-.5-5.1.4-6.8 2.3l-17 18.7c-2.3-.3-4.6-.5-6.9-.7l-13-21.6C260.9 1.3 258.6 0 256 0s-5 1.3-6.3 3.6l-13 21.6c-2.3.2-4.6.4-6.9.7l-17-18.7c-1.7-1.9-4.3-2.8-6.8-2.3s-4.6 2.3-5.5 4.7L192 33.3c-2.2.6-4.4 1.3-6.6 2l-20.3-15c-2.1-1.5-4.8-1.9-7.2-.9s-4.1 3.1-4.4 5.7l-3.7 25c-2 1.1-4 2.1-6 3.3L121 42.6c-2.3-1.1-5.1-.9-7.2.5s-3.4 3.9-3.2 6.4l1.2 25.3c-1.8 1.4-3.5 2.8-5.2 4.3L82 72.9c-2.5-.6-5.1.1-6.9 1.9s-2.5 4.5-1.9 6.9l6.2 24.6c-1.5 1.7-2.9 3.5-4.3 5.2l-25.3-1.2c-2.6-.1-5 1.1-6.4 3.2s-1.6 4.9-.5 7.2l10.8 22.9-3.3 6-25 3.7c-2.5.4-4.7 2.1-5.7 4.4-1 2.4-.6 5.1.9 7.2l15 20.3c-.7 2.2-1.4 4.4-2 6.6l-23.7 8.5c-2.4.9-4.2 2.9-4.7 5.5-.5 2.5.4 5.1 2.3 6.8l18.7 17c-.3 2.3-.5 4.6-.7 6.9l-21.6 13C1.3 251.1 0 253.4 0 256s1.3 4.9 3.6 6.3l21.6 13c.2 2.3.4 4.6.7 6.9l-18.7 17c-1.9 1.7-2.8 4.3-2.3 6.8s2.3 4.6 4.7 5.5l23.7 8.5c.6 2.2 1.3 4.4 2 6.6l-15 20.3c-1.5 2.1-1.9 4.8-.9 7.2s3.1 4.1 5.7 4.4l25 3.7c1.1 2 2.1 4 3.3 6L42.6 391c-1.1 2.3-.9 5.1.5 7.2 1.4 2 3.6 3.3 6.1 3.3h.4l25.3-1.2c1.4 1.8 2.8 3.5 4.3 5.2L73 430.1c-.6 2.5.1 5.1 1.9 6.9 1.4 1.4 3.3 2.1 5.2 2.1.6 0 1.2-.1 1.8-.2l24.6-6.2c1.7 1.5 3.5 2.9 5.2 4.3l-1.2 25.3c-.1 2.6 1.1 5 3.2 6.4 1.2.8 2.6 1.2 4.1 1.2 1.1 0 2.1-.2 3.1-.7l22.9-10.8 6 3.3 3.7 25c.4 2.5 2.1 4.7 4.4 5.7.9.4 1.9.6 2.8.6 1.5 0 3.1-.5 4.4-1.4l20.3-15c2.2.7 4.4 1.4 6.6 2l8.5 23.7c.9 2.4 2.9 4.2 5.5 4.7.5.1 1 .1 1.4.1 2 0 4-.9 5.4-2.4l17-18.7c2.3.3 4.6.5 6.9.7l13 21.6c1.3 2.2 3.7 3.6 6.3 3.6s4.9-1.3 6.3-3.6l13-21.6c2.3-.2 4.6-.4 6.9-.7l17 18.7c1.4 1.5 3.4 2.4 5.4 2.4.5 0 1 0 1.4-.1 2.5-.5 4.6-2.3 5.5-4.7l8.5-23.7c2.2-.6 4.4-1.3 6.6-2l20.3 15c1.3.9 2.8 1.4 4.4 1.4.9 0 1.9-.2 2.8-.6 2.4-1 4.1-3.1 4.4-5.7l3.7-25c2-1.1 4-2.1 6-3.3l22.9 10.8c1 .5 2.1.7 3.1.7 1.4 0 2.8-.4 4.1-1.2 2.1-1.4 3.4-3.9 3.2-6.4l-1.2-25.3c1.8-1.4 3.5-2.8 5.2-4.3l24.6 6.2c.6.1 1.2.2 1.8.2 1.9 0 3.8-.8 5.2-2.1 1.8-1.8 2.5-4.5 1.9-6.9l-6.2-24.6c1.5-1.7 2.9-3.5 4.3-5.2l25.3 1.2h.4c2.4 0 4.7-1.2 6.1-3.3s1.6-4.9.5-7.2l-10.8-22.9 3.3-6 25-3.7c2.5-.4 4.7-2.1 5.7-4.4 1-2.4.6-5.1-.9-7.2l-15-20.3c.7-2.2 1.4-4.4 2-6.6l23.7-8.5c2.4-.9 4.2-2.9 4.7-5.5.5-2.5-.4-5.1-2.3-6.8l-18.7-17c.3-2.3.5-4.6.7-6.9l21.6-13c2.2-1.3 3.6-3.7 3.6-6.3 0-2.5-1.3-4.8-3.6-6.2m-64.7 6.3c0 49.9-19.6 95.3-51.4 129l-33.7-5.3c-8-1.3-15.5 4.2-16.7 12.2l-5.4 33.8c-13 6.2-26.8 10.9-41.3 14L402.6 139c6.8 8.5 12.9 17.6 18.2 27.3l-15.5 30.5c-3.7 7.2-.8 16 6.4 19.7l30.5 15.5q1.5 11.7 1.5 24m-268.2 169.6-5.4-33.8c-1.3-8-8.8-13.4-16.7-12.2l-33.7 5.3c-31.9-33.7-51.4-79.1-51.4-129 0-8.2.5-16.2 1.6-24.2l30.5-15.5c7.2-3.7 10.1-12.5 6.4-19.7L91.3 166c5.3-9.6 11.4-18.7 18.2-27.3l107.4 300.7c-14.6-2.9-28.4-7.6-41.4-13.8m45.9-354.1 24.2 24.2c2.7 2.7 6.5 4.3 10.3 4.3 3.9 0 7.6-1.5 10.3-4.3l24.2-24.2c20.6 3.8 40 11.1 57.7 21.1l-79.8 226.9c-4.8 13.1-8.9 25.7-12.4 37.5-3.5-12-7.7-24.9-12.5-38.4L164.2 92.3c17.5-9.9 36.8-17 57.2-20.8\"/></svg>",
    "selfhst-kubernetes": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"kubernetes\"><path d=\"m254.2 7.6c-4.5.2-9 1.4-13 3.3l-178 85c-9.3 4.5-16.1 12.9-18.4 22.9L.9 309.8c-2 8.9-.4 18.2 4.6 25.9.6.9 1.2 1.8 1.9 2.7l123.2 153.2c6.5 8 16.3 12.7 26.6 12.7h197.6c10.4 0 20.1-4.7 26.6-12.7l123.2-153.2c6.5-8 8.9-18.5 6.6-28.6l-44-191c-2.3-10-9.1-18.4-18.4-22.9l-178-85c-5.2-2.4-10.9-3.5-16.6-3.3\" fill=\"#326ce5\"/><path d=\"m263.6 76.1q-3.1-3.5-7.6-3.5t-7.7 3.5q-3.1 3.5-3.1 8.4v.3.9q-.1 1.3 0 1.8 0 2.5.9 6.8l.6 3.3q1.6 13.3 1.2 19.3-.7 2.8-3.5 5.4l-.3 4.5q-9.5.7-19.2 3-41 9.3-69.6 39.7-.7-.4-2.4-1.7-1.1-.7-1.3-.9h-.1q-.2 0-.5.1-3.5.5-5.7-.7-4.8-3.2-14.2-12.8l-.2-.2q-.7-.8-2-2.3-3-3.4-5-5.1-.5-.5-1.9-1.5-.4-.3-.5-.4-3.3-2.7-7.5-2.8-5.4-.2-8.6 3.8-2.8 3.5-2 8.2.8 4.6 4.6 7.7h.1l.1.1q.5.4 1.4 1.1.6.5.8.7 2 1.4 5.7 3.4 2.1 1.2 3.1 1.8 11.5 7 15.8 11.1 1.4 1.5 2 5.6.1.3.1.4v.1l3.3 3q-13.9 20.9-19.5 45.4-5.8 25-2.1 50.6l-4.5 1.3q-.2.3-.6.8-2.5 3.2-3.9 3.8-6.1 1.8-19.1 3.1-1.2.1-3.6.2-4.2.1-6.6.6l-2.8.7h-.3q-4.8 1.1-7.5 5-2.6 3.8-1.6 8.1t5 6.6 8.8 1.3h.2q.1 0 .2-.1.4-.1 1.2-.2 1.1-.3 1.6-.4 2.5-.7 6.7-2.5 1.9-.8 2.9-1.2 12.9-4.6 18.6-5.5 2.1-.1 5.6 2 .3.1.4.2h.1l4.5-.8q7.9 24.5 24.1 44.4 15.7 19.5 37.2 32.3l-1.8 4.5q1.5 4 .9 6-2.2 5.6-9.6 17.2-.6.9-1.8 2.5-2.7 3.7-3.9 6-1 2-1.4 2.9-2.1 4.5-.7 9 1.3 4.4 5.2 6.3 4.1 1.9 8.4.2 4.4-1.8 6.5-6.2.1-.2.3-.7.8-1.4 1-2.1 1-2.2 2.1-6.3.6-2.2 1-3.5.8-2 2.3-6.2 3.2-9.6 5.9-12.8 1.2-1.4 4.5-2.2h.1l2.4-4.3q39 14.9 79.9 5.7 8.8-1.9 18.2-5.4.4.5 1.1 1.8 1 1.8 1.2 2.2h.1q.2.1.7.3 3.2.9 4.6 3 3 5.1 7.3 17.8.4 1.3 1 3.7 1.1 3.9 2.1 6.1.2.7 1 2.1.2.5.3.7 2.1 4.4 6.5 6.2 4.3 1.8 8.4-.2 4-1.9 5.3-6.4t-.8-8.9l-.7-1.4q-.5-1.1-.7-1.5-1.1-2.1-3.6-5.4-1.4-2-2.1-3.1l-.3-.4q-7.1-11.3-9.1-16.4-.8-2.4.5-5.6.2-.4.3-.7v-.1q-.3-.3-1.2-2.8-.4-1-.5-1.3 21.9-13 37.8-33.2 15.8-19.9 23.5-44.1 3.2.5 4.5.8h.1q.1-.1.4-.3 2.9-2.1 5.5-1.9 5.8.8 18.6 5.5 1 .4 2.9 1.3 4.1 1.7 6.7 2.4.5.1 1.6.4.8.1 1.2.2.1.1.2.1h.2q4.8 1.1 8.8-1.2 4.1-2.4 5-6.7 1-4.3-1.6-8.1-2.7-3.9-7.5-5-.3-.1-1-.3-1.5-.4-2.1-.4-2.4-.5-6.6-.6-2.4-.1-3.6-.2-.5-.1-1.2-.2-12.7-1.3-17.9-2.9-1.9-.8-4.2-4.1-.2-.3-.3-.5l-4.3-1.3q3.4-24.9-2.2-49.6-5.7-25-19.9-46.1.4-.4 1.5-1.4 1.8-1.5 2.2-1.9v-.1q.1-.3.1-.9.2-3.3 1.9-5 4.2-4 15.8-11.1 1-.6 3.2-1.8 3.7-1.9 5.7-3.4.6-.4 1.9-1.6.2-.2.4-.3 3.8-3.1 4.6-7.7.8-4.7-2-8.2t-7.5-3.7q-4.7-.3-8.6 2.7-.3.3-1.2 1l-1.2.9q-1.9 1.6-4.6 4.8-1.5 1.7-2.4 2.6l-1.6 1.6q-8.5 8.5-12.8 11.4-1.8 1.1-5.9.7h-.5l-4.1 2.8q-17.4-18.2-40.1-29.2-23-11.2-48.2-13.4 0-.6-.1-2-.1-2.2-.2-2.7v-.1q-.2-.1-.5-.5-2.6-2.3-3-4.7-.5-5.5 1.1-18.5l.1-.8q.2-1.2.6-3.5.8-4.2.9-6.6v-3q.2-5-2.8-8.5m52.9 96.6c-8-5.3-16.8-9.6-26-12.7q-10.1-3.2-21-4.6l3.2 55.8q0 2.9 2 5.3 2.4 2.9 6.1 3.4t6.6-1.7h.1l.2.1 45.3-32.2q-7.8-7.7-16.5-13.4m-74-17.3q-6.3.9-11.2 1.9-30.4 6.9-52.7 28.7l45.6 32.4h.1.1q2.4 1.8 5.4 1.8 3.8 0 6.5-2.6 2.6-2.6 2.8-6.3v-.1l.2-.1zm-80.7 51.7q-6.7 11.1-10.6 22.7c-2.3 6.7-3.8 13.7-4.7 20.7q-1.5 12.5-.1 25.6l53.4-15.4v-.2h.1q2.9-.8 4.8-3.2 2.3-2.9 2-6.6-.4-3.7-3.2-6.1v-.2zm188.1.1-41.5 37.1v.1q-2.2 1.9-3 4.9-.8 3.7 1.1 6.9 2 3.2 5.5 4.2h.1v.2l53.7 15.4q1.8-17.7-2.3-35.5-4.1-17.7-13.6-33.3m-102.4 40.1-10.6 13.2 3.8 16.5 15.3 7.4 15.3-7.4 3.8-16.5-10.7-13.2zm85.1 97.7c7.2-7 13.5-14.9 18.6-23.5q5.2-8.9 8.8-19.1l-55.3-9.4-.1.1q-.7-.2-2.2-.2-2.1.2-3.3 1-3.4 1.6-4.8 5.1-1.3 3.5.2 7l-.1.1 21.5 51.8q9.1-5.8 16.7-12.9m-168.7-19.5c3.8 5.8 8.2 11.2 13 16.2q8.7 8.8 19.6 15.9l21.3-51.3-.2-.2q1.2-3.1.5-5.8-.8-3.1-3.3-5.1t-5.6-2.1q-.6 0-1.8.2l-.1-.1-54.8 9.3q4.5 12.4 11.4 23m91.7-9.8q2.3-.1 4.3.9 2.8 1.3 4.2 4h.2l27 48.8q-5.2 1.8-10.6 3-30.6 6.9-59.9-3.1l26.9-48.7q2.7-4.7 7.9-4.9\" fill=\"#fff\" fill-rule=\"evenodd\"/></svg>",
    "mdi-raspberry-pi": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-raspberry-pi\" viewBox=\"0 0 24 24\"><path d=\"M20,8H22V10H20V8M4,5H20A2,2 0 0,1 22,7H19V9H5V13H8V16H19V17H22A2,2 0 0,1 20,19H16V20H14V19H11V20H7V19H4A2,2 0 0,1 2,17V7A2,2 0 0,1 4,5M19,15H9V10H19V11H22V13H19V15M13,12V14H15V12H13M5,6V8H6V6H5M7,6V8H8V6H7M9,6V8H10V6H9M11,6V8H12V6H11M13,6V8H14V6H13M15,6V8H16V6H15M20,14H22V16H20V14Z\"/></svg>",
    "mdi-desktop-tower-monitor": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-desktop-tower-monitor\" viewBox=\"0 0 24 24\"><path d=\"M22,18H17A1,1 0 0,1 16,17V7A1,1 0 0,1 17,6H22A1,1 0 0,1 23,7V17A1,1 0 0,1 22,18M22,8H17V9H22V8M22,10H17V11H22V10M9,15V17H10V18H5V17H6V15H2A1,1 0 0,1 1,14V7A1,1 0 0,1 2,6H13A1,1 0 0,1 14,7V14A1,1 0 0,1 13,15H9M12,8H3V13H12V8Z\"/></svg>",
    "mdi-cctv": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cctv\" viewBox=\"0 0 24 24\"><path d=\"M6.03 12.03L8.03 15.5L5.5 18.68L2 12.62L6.03 12.03M17 18V15.29C17.88 14.9 18.5 14.03 18.5 13C18.5 12.43 18.3 11.9 17.97 11.5L19.94 10.35C20.95 9.76 21.3 8.47 20.71 7.46L19.33 5.06C18.74 4.05 17.45 3.7 16.44 4.28L8.31 9C7.36 9.53 7.03 10.75 7.58 11.71L9.08 14.31C9.63 15.26 10.86 15.59 11.81 15.04L13.69 13.96C13.94 14.55 14.41 15.03 15 15.29V18C15 19.1 15.9 20 17 20H22V18H17Z\"/></svg>",
    "selfhst-mosquitto": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"mosquitto\"><path d=\"m256.1 451.2 7.1-97.5 5.8-79.1c12-5 20.4-16.9 20.4-30.6 0-18.4-14.9-33.2-33.2-33.2-18.4 0-33.2 14.9-33.2 33.2 0 13.8 8.4 25.6 20.4 30.6l5.8 79.1z\" fill=\"#f3771c\" fill-rule=\"evenodd\"/><path d=\"m28.8 243.7c0 56.3 20.6 108.9 56.2 149.6l-21.5 19.2C23.3 366.8-.1 307.3-.1 243.7c0-71.6 29.5-136.4 76.9-182.9l1.1 1 63.6 57C81.8 173.5 69.4 262.7 111 331.3l22-19.6c-31.7-57.2-19.6-129.6 30.3-173.5l21.7 19.5 19.4 17.4 20.1 18c-7.5 4.7-13.9 11-18.6 18.5-5.9 9.2-9.2 20.2-9.2 32 0 26.2 17 48.5 40.5 56.5l2 27.6c-39.2-7.9-68.8-42.6-68.8-84.1 0-18.5 5.9-35.6 15.9-49.6l-19.2-17.2-.1-.1c-31.5 41.9-29.6 100 4.4 139.6l-64.5 57.8c-63.5-72.8-65.3-180.6-4.5-255.4L80.8 99.3c-29.7 36-48.5 81.4-51.4 131l-.1.1.1.1c-.5 4.5-.6 8.8-.6 13.2M275.1 300c23.5-8 40.5-30.2 40.5-56.5 0-11.8-3.4-22.8-9.3-32-4.7-7.5-11.1-13.9-18.6-18.5l20.1-18 19.4-17.4 21.8-19.5c49.9 43.9 61.9 116.2 30.2 173.5l22 19.6c41.6-68.6 29.3-157.8-30.5-212.5l63.6-57 1.1-1c47.5 46.5 76.9 111.3 76.9 182.9 0 63.6-23.4 123.1-63.6 168.9l-21.5-19.2c35.6-40.8 56.2-93.4 56.2-149.6 0-4.4-.1-8.8-.4-13l.1-.1-.1-.1c-2.9-49.6-21.6-95-51.4-131l-21.5 19.2c60.7 74.7 59 182.6-4.5 255.4l-64.5-57.7c33.9-39.6 35.9-97.8 4.4-139.6l-.1.1-19.5 17.1c10 14 15.9 31.1 15.9 49.6 0 41.5-29.5 76.2-68.8 84.1z\" fill=\"#3c5280\" fill-rule=\"evenodd\"/></svg>",
    "mdi-motion-sensor": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-motion-sensor\" viewBox=\"0 0 24 24\"><path d=\"M10,0.2C9,0.2 8.2,1 8.2,2C8.2,3 9,3.8 10,3.8C11,3.8 11.8,3 11.8,2C11.8,1 11,0.2 10,0.2M15.67,1A7.33,7.33 0 0,0 23,8.33V7A6,6 0 0,1 17,1H15.67M18.33,1C18.33,3.58 20.42,5.67 23,5.67V4.33C21.16,4.33 19.67,2.84 19.67,1H18.33M21,1A2,2 0 0,0 23,3V1H21M7.92,4.03C7.75,4.03 7.58,4.06 7.42,4.11L2,5.8V11H3.8V7.33L5.91,6.67L2,22H3.8L6.67,13.89L9,17V22H10.8V15.59L8.31,11.05L9.04,8.18L10.12,10H15V8.2H11.38L9.38,4.87C9.08,4.37 8.54,4.03 7.92,4.03Z\"/></svg>",
    "mdi-water-alert": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-water-alert\" viewBox=\"0 0 24 24\"><path d=\"M10 3.25C10 3.25 16 10 16 14C16 17.31 13.31 20 10 20S4 17.31 4 14C4 10 10 3.25 10 3.25M20 7V13H18V7H20M18 17H20V15H18V17Z\"/></svg>",
    "mdi-lightbulb-group": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-lightbulb-group\" viewBox=\"0 0 24 24\"><path d=\"M15 14V16A1 1 0 0 1 14 17H10A1 1 0 0 1 9 16V14A5 5 0 1 1 15 14M14 18H10V19A1 1 0 0 0 11 20H13A1 1 0 0 0 14 19M7 19V18H5V19A1 1 0 0 0 6 20H7.17A2.93 2.93 0 0 1 7 19M5 10A6.79 6.79 0 0 1 5.68 7A4 4 0 0 0 4 14.45V16A1 1 0 0 0 5 17H7V14.88A6.92 6.92 0 0 1 5 10M17 18V19A2.93 2.93 0 0 1 16.83 20H18A1 1 0 0 0 19 19V18M18.32 7A6.79 6.79 0 0 1 19 10A6.92 6.92 0 0 1 17 14.88V17H19A1 1 0 0 0 20 16V14.45A4 4 0 0 0 18.32 7Z\"/></svg>",
    "mdi-valve": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-valve\" viewBox=\"0 0 24 24\"><path d=\"M4 22H2V2H4M22 2H20V22H22M17.24 5.34L13.24 9.34A3 3 0 0 0 9.24 13.34L5.24 17.34L6.66 18.76L10.66 14.76A3 3 0 0 0 14.66 10.76L18.66 6.76Z\"/></svg>",
    "mdi-speaker": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-speaker\" viewBox=\"0 0 24 24\"><path d=\"M12,12A3,3 0 0,0 9,15A3,3 0 0,0 12,18A3,3 0 0,0 15,15A3,3 0 0,0 12,12M12,20A5,5 0 0,1 7,15A5,5 0 0,1 12,10A5,5 0 0,1 17,15A5,5 0 0,1 12,20M12,4A2,2 0 0,1 14,6A2,2 0 0,1 12,8C10.89,8 10,7.1 10,6C10,4.89 10.89,4 12,4M17,2H7C5.89,2 5,2.89 5,4V20A2,2 0 0,0 7,22H17A2,2 0 0,0 19,20V4C19,2.89 18.1,2 17,2Z\"/></svg>",
    "mdi-lock-smart": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-lock-smart\" viewBox=\"0 0 24 24\"><path d=\"M12,2A6,6 0 0,0 6,8V16A6,6 0 0,0 12,22A6,6 0 0,0 18,16V8A6,6 0 0,0 12,2M8,6H10V8H8V6M11,6H13V8H11V6M14,6H16V8H14V6M8,9H10V11H8V9M11,9H13V11H11V9M14,9H16V11H14V9M8,12H10V14H8V12M11,12H13V14H11V12M14,12H16V14H14V12M12,16A2,2 0 0,1 14,18A2,2 0 0,1 12,20A2,2 0 0,1 10,18A2,2 0 0,1 12,16Z\"/></svg>",
    "mdi-blinds": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-blinds\" viewBox=\"0 0 24 24\"><path d=\"M3,2H21A1,1 0 0,1 22,3V5A1,1 0 0,1 21,6H20V13A1,1 0 0,1 19,14H13V16.17C14.17,16.58 15,17.69 15,19A3,3 0 0,1 12,22A3,3 0 0,1 9,19C9,17.69 9.83,16.58 11,16.17V14H5A1,1 0 0,1 4,13V6H3A1,1 0 0,1 2,5V3A1,1 0 0,1 3,2M12,18A1,1 0 0,0 11,19A1,1 0 0,0 12,20A1,1 0 0,0 13,19A1,1 0 0,0 12,18Z\"/></svg>",
    "mdi-power-socket-us": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-power-socket-us\" viewBox=\"0 0 24 24\"><path d=\"M8,7H10V12H8V7M4.22,2H19.78C21,2 22,3 22,4.22V19.78A2.22,2.22 0 0,1 19.78,22H4.22C3,22 2,21 2,19.78V4.22A2.22,2.22 0 0,1 4.22,2M12,4A8,8 0 0,0 4,12A8,8 0 0,0 12,20A8,8 0 0,0 20,12A8,8 0 0,0 12,4M14,7.5H16V11.5H14V7.5M10.5,16.25A1.5,1.5 0 0,1 12,14.75A1.5,1.5 0 0,1 13.5,16.25V17H10.5V16.25Z\"/></svg>",
    "mdi-robot-vacuum": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-robot-vacuum\" viewBox=\"0 0 24 24\"><path d=\"M12,2C14.65,2 17.19,3.06 19.07,4.93L17.65,6.35C16.15,4.85 14.12,4 12,4C9.88,4 7.84,4.84 6.35,6.35L4.93,4.93C6.81,3.06 9.35,2 12,2M3.66,6.5L5.11,7.94C4.39,9.17 4,10.57 4,12A8,8 0 0,0 12,20A8,8 0 0,0 20,12C20,10.57 19.61,9.17 18.88,7.94L20.34,6.5C21.42,8.12 22,10.04 22,12A10,10 0 0,1 12,22A10,10 0 0,1 2,12C2,10.04 2.58,8.12 3.66,6.5M12,6A6,6 0 0,1 18,12C18,13.59 17.37,15.12 16.24,16.24L14.83,14.83C14.08,15.58 13.06,16 12,16C10.94,16 9.92,15.58 9.17,14.83L7.76,16.24C6.63,15.12 6,13.59 6,12A6,6 0 0,1 12,6M12,8A1,1 0 0,0 11,9A1,1 0 0,0 12,10A1,1 0 0,0 13,9A1,1 0 0,0 12,8Z\"/></svg>",
    "selfhst-frigate": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"frigate\"><path d=\"m96 484.8c1.8 14.8 17.3 24.8 8.1 27.1s-49.6-73.3-58.9-105.6-14.4-68.7-12.1-89.5 121.8-53.1 121.8-61.8-38.7-.6-40.4-7.5 29.2-2.8 37.5-13.9c13-17.3 29.4-14.4 39.8-23.7 10.4-9.2 23.1-44.5 25.4-59.5s-23.1-32.3-30-43.9c-6.9-11.5 15-19.6 68.1-41.6S477-5.5 479.3.2s-55.4 30-95.8 45-106.2 43.9-106.2 52 3.5 14.4 1.2 32.9-2.6 27.1-6.9 39.3c-2.9 8.1-5.8 27.1 0 44.5 4.6 13.9 19.6 24.2 26.6 26.6 5.8.4 21.7.9 39.3 0 21.9-1.2 53.1 1.2 53.1 6.9s-47.3 2.3-47.3 10.4 48.5-1.2 47.3 6.9-40.4 4.6-61.2 4.6c-16.6 0-41.2-.8-52-4.6L275 273c-3.8 0-11.9 2.3-20.2 2.3-10.4 0-11 3.5-30 3.5s-13.3-1.2-30.6-2.3-82 48.5-93.5 64.7-4.6 55.4-4.6 73.3c-.1 16-2.4 51.8-.1 70.3\"/></svg>"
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
    "rackFrameStroke": "#4fd1c5",
    "rackLineColor": "#475569",
    "rackTextColor": "#4fd1c5",
    "rackGridEnabled": true,
    "viewOnly": false,
    "defaultEdgeRouting": "straight",
    "animateConnections": false,
    "animationStyle": "arrows",
    "animationDirection": "all",
    "animationSpeed": 1.5,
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
    "mappingMode": "network",
    "autoPingEnabled": false,
    "autoPingInterval": 60,
    "canvasTemplate": "grid"
  },
  "autoPingEnabled": false,
  "autoPingInterval": 60,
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
            "dhcp",
            {
              "type": "icon",
              "library": "selfhst",
              "name": "wireguard"
            }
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
            "enabled": true,
            "protocol": "https",
            "customUrl": "https://10.10.10.1",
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
            "enabled": true,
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
            "enabled": true,
            "protocol": "custom",
            "customUrl": "https://10.10.20.11:8006",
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
            "enabled": true,
            "protocol": "custom",
            "customUrl": "https://10.10.20.12:8006",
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
            "enabled": true,
            "protocol": "https",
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
            "enabled": true,
            "protocol": "custom",
            "customUrl": "http://10.10.20.30:8123",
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
            "containers",
            {
              "type": "icon",
              "library": "selfhst",
              "name": "jellyfin"
            },
            {
              "type": "icon",
              "library": "selfhst",
              "name": "immich"
            },
            {
              "type": "icon",
              "library": "selfhst",
              "name": "vaultwarden"
            }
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
            "enabled": true,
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
            "enabled": true,
            "protocol": "https",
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
            "enabled": true,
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
            "enabled": true,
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
            "enabled": true,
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
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "ont": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "router-network"
            }
          }
        },
        "opnsense": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "wall-fire"
            }
          }
        },
        "wireguard": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "wireguard"
            }
          }
        },
        "laptop": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "laptop"
            }
          }
        },
        "offsite": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cloud-upload"
            }
          }
        },
        "core": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "pve1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "proxmox"
            }
          }
        },
        "pve2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "proxmox"
            }
          }
        },
        "nas": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "truenas-scale"
            }
          }
        },
        "haos": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "home-assistant"
            }
          }
        },
        "docker": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "docker"
            }
          }
        },
        "adguard": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "adguard-home"
            }
          }
        },
        "caddy": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "caddy"
            }
          }
        },
        "pbs": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "proxmox"
            }
          }
        },
        "poe": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "ap1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "kvm": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "console"
            }
          }
        },
        "ap2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "zigbee": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "zigbee"
            }
          }
        },
        "doorbell": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "doorbell-video"
            }
          }
        },
        "tv": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "television"
            }
          }
        },
        "thermo": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "thermostat"
            }
          }
        },
        "guest1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "laptop"
            }
          }
        },
        "guest2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cellphone"
            }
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
        "rackFrameStroke": "#4fd1c5",
        "rackLineColor": "#475569",
        "rackTextColor": "#4fd1c5",
        "rackGridEnabled": true,
        "viewOnly": false,
        "defaultEdgeRouting": "straight",
        "animateConnections": false,
        "animationStyle": "arrows",
        "animationDirection": "all",
        "animationSpeed": 1.5,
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
        "mappingMode": "network",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "grid"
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
            "enabled": true,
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
            "enabled": true,
            "protocol": "https",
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
            "subOffsetY": -45,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "rk-poe": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 37,
            "subOffsetX": 185,
            "subOffsetY": -45,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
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
            "subOffsetY": -45,
            "icon": {
              "library": "mdi",
              "name": "wall-fire"
            }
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
            "subOffsetY": -84,
            "icon": {
              "library": "selfhst",
              "name": "proxmox"
            }
          }
        },
        "rk-pve2": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 76,
            "subOffsetX": 185,
            "subOffsetY": -84,
            "icon": {
              "library": "selfhst",
              "name": "proxmox"
            }
          }
        },
        "rk-nas": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 78,
            "subOffsetX": 185,
            "subOffsetY": -86,
            "icon": {
              "library": "selfhst",
              "name": "truenas-scale"
            }
          }
        },
        "rk-kvm": {
          "all": {
            "titleSize": 17,
            "subSize": 13,
            "titleOffsetX": 185,
            "titleOffsetY": 24,
            "subOffsetX": 185,
            "subOffsetY": -32,
            "icon": {
              "library": "mdi",
              "name": "console"
            }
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
            "subOffsetY": -82,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "mr-pc1": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "mr-pc2": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "mr-pc3": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "mr-pi": {
          "all": {
            "titleSize": 22,
            "subSize": 16,
            "titleOffsetX": 200,
            "titleOffsetY": 76,
            "subOffsetX": 200,
            "subOffsetY": -82,
            "icon": {
              "library": "mdi",
              "name": "raspberry-pi"
            }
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
            "subSize": 26,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "x-ap1": {
          "all": {
            "titleSize": 35,
            "subSize": 26,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "x-ap2": {
          "all": {
            "titleSize": 35,
            "subSize": 26,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "x-desk": {
          "all": {
            "titleSize": 35,
            "subSize": 26,
            "icon": {
              "library": "mdi",
              "name": "desktop-tower-monitor"
            }
          }
        },
        "x-cam": {
          "all": {
            "titleSize": 35,
            "subSize": 26,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "x-laptop": {
          "all": {
            "titleSize": 35,
            "subSize": 26,
            "icon": {
              "library": "mdi",
              "name": "laptop"
            }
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
        "rackFrameStroke": "#4fd1c5",
        "rackLineColor": "#475569",
        "rackTextColor": "#4fd1c5",
        "rackGridEnabled": true,
        "viewOnly": false,
        "defaultEdgeRouting": "straight",
        "animateConnections": false,
        "animationStyle": "arrows",
        "animationDirection": "all",
        "animationSpeed": 1.5,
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
        "mappingMode": "network",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "grid"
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
            "subSize": 25,
            "icon": {
              "library": "selfhst",
              "name": "home-assistant"
            }
          }
        },
        "mqtt": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "selfhst",
              "name": "mosquitto"
            }
          }
        },
        "z2m": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "zigbee"
            }
          }
        },
        "z-motion": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "motion-sensor"
            }
          }
        },
        "z-leak": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "water-alert"
            }
          }
        },
        "z-bulb": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "lightbulb-group"
            }
          }
        },
        "z-valve": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "valve"
            }
          }
        },
        "speaker": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "speaker"
            }
          }
        },
        "t-lock": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "lock-smart"
            }
          }
        },
        "t-blind": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "blinds"
            }
          }
        },
        "t-plug": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "power-socket-us"
            }
          }
        },
        "w-thermo": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "thermostat"
            }
          }
        },
        "w-door": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "doorbell-video"
            }
          }
        },
        "w-vac": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "robot-vacuum"
            }
          }
        },
        "w-tv": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "television"
            }
          }
        },
        "iot-ap": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "nvr": {
          "all": {
            "titleSize": 34,
            "subSize": 25,
            "icon": {
              "library": "selfhst",
              "name": "frigate"
            }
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
        "rackFrameStroke": "#4fd1c5",
        "rackLineColor": "#475569",
        "rackTextColor": "#4fd1c5",
        "rackGridEnabled": true,
        "viewOnly": false,
        "defaultEdgeRouting": "straight",
        "animateConnections": false,
        "animationStyle": "arrows",
        "animationDirection": "all",
        "animationSpeed": 1.5,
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
        "mappingMode": "smarthome",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "grid"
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
      "data": "ENCRYPTED:{\"v\":2,\"kdf\":\"PBKDF2-SHA256\",\"iter\":600000,\"salt\":\"Xp4a1crWEDE8IPIEa83qgg==\",\"iv\":\"4Hn6cB8RiRoNC4Pz\",\"ct\":\"TfFfsTln6Bv8wJsn7YNw2Uwjhb6wURJ9WIo3ndroHcZtEIefEQqFSG71yoj+n0u5B6EXaYIzedmiwzBmm3R5XpT4/vN4aK5N9frcyXzlkOwTdUORs0OzGGtEqbb/EsulYUX77hoR6l+cz6+Hn/bgdbEqOVsOePxAC/HSrABLEQAVdr52qUqczg0MKANh8TjBm747bVyC7e+Yn1cmUyJoe/AqnwIHOGnAFewtgiFbGHwo9/EFbPgIRm1Oq1WnvFAjNYHpAYLiCWoHLILj+0G+maWYK1wHtPT50t20kHdAyWb9VIth445n6Q31/lUEMURGjcNIW8TAKdTNSmzVcX+2FzoS2ebrDXxSgPB9onyKowarFOzn/KeApsLvgqK4xDOXAjsMTQS1eefgH91Vq4tWJHlDAY7jdlriE2OGZqKIFO6buFF8ZfpgZTcEp4INktjkgQV+/rWJvthv6y9Q0E36sg5P1Gb12bcw5+Rzb60exgjuTg1vHIHS23RdEaIxbR5OPu5s+6rxQcWBcKKweqbN4cDqUahJlSxi+x95wV6pV5TGCCjJ1AQJ5U2xpK9v0iwz1AaowW3MpVIMAtwVoB2mnPuXE0ecUAOPBwUvVavzvBki/hRqGVzWLZ5BSa/Z0zkL/Cvmxp+f7YwUPxeMvHU=\"}"
    }
  },
  "auditLog": [
    {
      "timestamp": 1796682843315,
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

> Exported from The One File on 2026-12-07T22:34:03.326Z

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"earth"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"router-network"}}}`

### opnsense
- **Name:** OPNsense
- **IP:** 10.10.10.1
- **Role:** Firewall and router
- **Shape:** firewall
- **Tags:** `["core","firewall","dhcp",{"type":"icon","library":"selfhst","name":"wireguard"}]`
- **Layer:** layer3
- **MAC:** 02:00:5E:10:00:02
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"https://10.10.10.1","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1493, 995
- **Size:** 79
- **Notes:**
  - <h3>OPNsense edge firewall</h3><p>Fanless four port box. 2.5GbE WAN to the ONT, 10GbE trunk to the core switch with every VLAN tagged.</p><ul><li>DHCP and Unbound forwarding to AdGuard Home</li><li>Inter VLAN rules: IoT and Guest can only reach the internet</li><li>WireGuard on UDP 51820 for roaming devices</li><li>Nightly config backup to the NAS</li></ul><table><thead><tr><th>VLAN</th><th>Name</th><th>Subnet</th></tr></thead><tbody><tr><td>10</td><td>Mgmt</td><td>10.10.10.0/24</td></tr><tr><td>20</td><td>Servers</td><td>10.10.20.0/24</td></tr><tr><td>30</td><td>IoT</td><td>10.10.30.0/24</td></tr><tr><td>40</td><td>Guest</td><td>10.10.40.0/24</td></tr><tr><td>99</td><td>WireGuard</td><td>10.10.99.0/24</td></tr></tbody></table><pre><code>[Interface]<br>Address = 10.10.99.1/24<br>ListenPort = 51820<br><br>[Peer]<br># roaming laptop<br>AllowedIPs = 10.10.99.10/32</code></pre>
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"wall-fire"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"wireguard"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"laptop"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"cloud-upload"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1493, 1323
- **Size:** 76
- **Notes:**
  - <h3>Port map</h3><ul><li>SFP+ 1: OPNsense trunk</li><li>SFP+ 2: PoE switch</li><li>SFP+ 3 to 5: pve1, pve2, NAS</li><li>SFP+ 8: spare</li></ul>
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"custom","customUrl":"https://10.10.20.11:8006","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 369, 1705
- **Size:** 74
- **Notes:**
  - <h3>Proxmox node pve1</h3><ul><li>Ryzen 7, 64 GB ECC, 2 x 1 TB NVMe ZFS mirror</li><li>Dual 10GbE: vmbr0 VLAN aware bridge</li><li>Clustered with pve2, QDevice runs on the NAS</li></ul><pre><code>pvecm status<br>Quorate: Yes<br>Nodes: 2 plus QDevice<br>Total votes: 3</code></pre>
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"proxmox"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"custom","customUrl":"https://10.10.20.12:8006","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 808, 1705
- **Size:** 74
- **Notes:**
  - Second cluster node. Mini PC, 32 GB RAM, 10GbE through a Thunderbolt adapter.
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"proxmox"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1246, 1705
- **Size:** 74
- **Notes:**
  - <h3>Backups</h3><ol><li>Proxmox Backup Server pulls every VM at 01:00</li><li>NAS snapshots every hour, kept for 48 hours</li><li>Offsite sync at 03:00, encrypted before upload</li></ol><p><b>Rule:</b> three copies, two media, one offsite.</p>
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"truenas-scale"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"custom","customUrl":"http://10.10.20.30:8123","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 260, 2059
- **Size:** 55
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"home-assistant"}}}`

### docker
- **Name:** Docker Host
- **IP:** 10.10.20.31
- **Role:** VM
- **Shape:** docker
- **Tags:** `["containers",{"type":"icon","library":"selfhst","name":"jellyfin"},{"type":"icon","library":"selfhst","name":"immich"},{"type":"icon","library":"selfhst","name":"vaultwarden"}]`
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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"docker"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 739, 2059
- **Size:** 55
- **Notes:**
  - Primary DNS for every VLAN. Upstream DNS over TLS. Local zone lab.home.arpa.
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"adguard-home"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 972, 2059
- **Size:** 55
- **Notes:**
  - Wildcard certificate for *.lab.home.arpa. Only reachable from LAN and WireGuard.
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"caddy"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"proxmox"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1726, 1705
- **Size:** 68
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2055, 1705
- **Size:** 63
- **Notes:**
  - SSIDs: Willow (VLAN 10 and 20 by key), Willow IoT (VLAN 30), Willow Guest (VLAN 40).
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"access-point"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"console"}}}`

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
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2055, 2059
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"access-point"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"zigbee"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"doorbell-video"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"television"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"thermostat"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"laptop"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"cellphone"}}}`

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

