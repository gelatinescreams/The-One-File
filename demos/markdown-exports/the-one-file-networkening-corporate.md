<!--THEONEFILE_CONFIG
{
  "nodeData": {
    "ispa": {
      "shape": "cloud",
      "name": "ISP A",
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
    "ispb": {
      "shape": "cloud",
      "name": "ISP B",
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
    "fw1": {
      "shape": "firewall",
      "name": "FW 1 Active",
      "ip": "10.20.0.2",
      "role": "Edge firewall",
      "tags": [
        "edge",
        "ha",
        {
          "type": "icon",
          "library": "mdi",
          "name": "shield-check"
        }
      ],
      "notes": [
        "<h3>Edge firewall cluster</h3><p>Active and passive pair. State sync over a dedicated 10G link, both WAN circuits on each node.</p><table><thead><tr><th>Circuit</th><th>Block</th><th>Speed</th></tr></thead><tbody><tr><td>ISP A fiber</td><td>203.0.113.0/29</td><td>1 Gbps</td></tr><tr><td>ISP B coax</td><td>198.51.100.0/29</td><td>500 Mbps</td></tr></tbody></table><ul><li>SD WAN hub for every branch</li><li>DMZ on VLAN 100</li><li>IPS on, TLS inspection for user VLANs only</li></ul>"
      ],
      "mac": "02:00:5E:20:00:02",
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
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "fw2": {
      "shape": "firewall",
      "name": "FW 2 Passive",
      "ip": "10.20.0.3",
      "role": "Edge firewall",
      "tags": [
        "edge",
        "ha"
      ],
      "notes": [],
      "mac": "02:00:5E:20:00:03",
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
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "core1": {
      "shape": "switch",
      "name": "Core 1",
      "ip": "10.20.0.11",
      "role": "Core switch, stack member 1",
      "tags": [
        "core"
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
        "enabled": true,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "core2": {
      "shape": "switch",
      "name": "Core 2",
      "ip": "10.20.0.12",
      "role": "Core switch, stack member 2",
      "tags": [
        "core"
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
        "enabled": true,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "dmzsw": {
      "shape": "switch",
      "name": "DMZ Switch",
      "ip": "203.0.113.1",
      "role": "",
      "tags": [
        "dmz"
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
    "web": {
      "shape": "server",
      "name": "Web Server",
      "ip": "203.0.113.3",
      "role": "Customer portal",
      "tags": [
        "dmz",
        "web"
      ],
      "notes": [],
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
        "enabled": true,
        "protocol": "https",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "mail": {
      "shape": "server",
      "name": "Mail Relay",
      "ip": "203.0.113.4",
      "role": "SMTP relay",
      "tags": [
        "dmz",
        "mail"
      ],
      "notes": [],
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
    "rproxy": {
      "shape": "load-balancer",
      "name": "Reverse Proxy",
      "ip": "203.0.113.5",
      "role": "TLS offload",
      "tags": [
        "dmz"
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
    "vpn": {
      "shape": "vpn",
      "name": "Remote Access",
      "ip": "203.0.113.6",
      "role": "Client VPN",
      "tags": [
        "dmz",
        "vpn"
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
    "hv1": {
      "shape": "server",
      "name": "HV 01",
      "ip": "10.20.20.11",
      "role": "Hypervisor",
      "tags": [
        "cluster"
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
        "protocol": "https",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "hv2": {
      "shape": "server",
      "name": "HV 02",
      "ip": "10.20.20.12",
      "role": "Hypervisor",
      "tags": [
        "cluster"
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
        "protocol": "https",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "hv3": {
      "shape": "server",
      "name": "HV 03",
      "ip": "10.20.20.13",
      "role": "Hypervisor",
      "tags": [
        "cluster"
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
        "protocol": "https",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "dc01": {
      "shape": "vm",
      "name": "DC01",
      "ip": "10.20.20.21",
      "role": "Domain controller, DNS",
      "tags": [
        "identity"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer4",
      "assignedRack": "",
      "hostedOn": "hv1",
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
    "fs01": {
      "shape": "vm",
      "name": "FS01",
      "ip": "10.20.20.22",
      "role": "File server",
      "tags": [
        "files"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer4",
      "assignedRack": "",
      "hostedOn": "hv2",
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
    "erp01": {
      "shape": "vm",
      "name": "ERP01",
      "ip": "10.20.20.23",
      "role": "ERP application",
      "tags": [
        "erp"
      ],
      "notes": [],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer4",
      "assignedRack": "",
      "hostedOn": "hv3",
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
    "srvsw": {
      "shape": "switch",
      "name": "Server Switch",
      "ip": "10.20.0.21",
      "role": "25G leaf",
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
    "san": {
      "shape": "database",
      "name": "SAN",
      "ip": "10.20.21.10",
      "role": "iSCSI, 120 TB",
      "tags": [
        "storage"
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
    "bkp": {
      "shape": "nas",
      "name": "Backup Appliance",
      "ip": "10.20.21.20",
      "role": "Immutable backups",
      "tags": [
        "backup"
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
    "dist1": {
      "shape": "switch",
      "name": "Dist Floor 1",
      "ip": "10.20.0.31",
      "role": "",
      "tags": [],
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
    "dist2": {
      "shape": "switch",
      "name": "Dist Floor 2",
      "ip": "10.20.0.32",
      "role": "",
      "tags": [],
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
    "wlc": {
      "shape": "router",
      "name": "Wi Fi Controller",
      "ip": "10.20.10.5",
      "role": "Manages 18 APs",
      "tags": [
        "wifi"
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
    "pbx": {
      "shape": "server",
      "name": "Call Manager",
      "ip": "10.20.40.5",
      "role": "SIP and voicemail",
      "tags": [
        "voice"
      ],
      "notes": [],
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
    "sip": {
      "shape": "cloud",
      "name": "SIP Trunk",
      "ip": "",
      "role": "30 channels",
      "tags": [
        "voice"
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
    "acc1a": {
      "shape": "switch",
      "name": "Access 1A",
      "ip": "10.20.0.41",
      "role": "48 port PoE",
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
    "acc1b": {
      "shape": "switch",
      "name": "Access 1B",
      "ip": "10.20.0.42",
      "role": "48 port PoE",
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
    "acc2a": {
      "shape": "switch",
      "name": "Access 2A",
      "ip": "10.20.0.43",
      "role": "48 port PoE",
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
    "acc2b": {
      "shape": "switch",
      "name": "Access 2B",
      "ip": "10.20.0.44",
      "role": "48 port PoE",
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
    "pcs": {
      "shape": "pc",
      "name": "Desktops",
      "ip": "VLAN 30",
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
    "phones": {
      "shape": "phone",
      "name": "IP Phones",
      "ip": "VLAN 40",
      "role": "",
      "tags": [
        "voice"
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
    "printer": {
      "shape": "printer",
      "name": "Printers",
      "ip": "VLAN 50",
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
    "laptops": {
      "shape": "laptop",
      "name": "Docked Laptops",
      "ip": "VLAN 30",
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
    "ap1": {
      "shape": "access-point",
      "name": "AP Floor 1",
      "ip": "10.20.10.21",
      "role": "",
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
    "ap2": {
      "shape": "access-point",
      "name": "AP Floor 2",
      "ip": "10.20.10.22",
      "role": "",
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
    "ap3": {
      "shape": "access-point",
      "name": "AP Lobby",
      "ip": "10.20.10.23",
      "role": "",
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
    }
  },
  "edgeData": {
    "list": [
      {
        "id": "edge-hq-19",
        "from": "ispa",
        "to": "fw1",
        "width": 5.8,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "1 Gbps fiber",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-20",
        "from": "ispb",
        "to": "fw2",
        "width": 5.8,
        "color": "#eab308",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "500 Mbps coax",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-21",
        "from": "fw1",
        "to": "fw2",
        "width": 4.7,
        "color": "#f43f5e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "ha0",
        "toPort": "ha0",
        "lineStyle": "dashed",
        "routing": "straight",
        "label": "HA sync",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-22",
        "from": "fw1",
        "to": "core1",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10G",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-23",
        "from": "fw2",
        "to": "core2",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10G",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-24",
        "from": "core1",
        "to": "core2",
        "width": 8.2,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "40G stack",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-25",
        "from": "fw2",
        "to": "dmzsw",
        "width": 4.7,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "port5",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "VLAN 100",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-26",
        "from": "dmzsw",
        "to": "web",
        "width": 4.7,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-27",
        "from": "dmzsw",
        "to": "mail",
        "width": 4.7,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-28",
        "from": "dmzsw",
        "to": "rproxy",
        "width": 4.7,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-29",
        "from": "dmzsw",
        "to": "vpn",
        "width": 4.7,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-30",
        "from": "core1",
        "to": "srvsw",
        "width": 5.8,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "2 x 25G",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-31",
        "from": "srvsw",
        "to": "hv1",
        "width": 4.7,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-32",
        "from": "srvsw",
        "to": "hv2",
        "width": 4.7,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-33",
        "from": "srvsw",
        "to": "hv3",
        "width": 4.7,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-34",
        "from": "srvsw",
        "to": "san",
        "width": 5.8,
        "color": "#f97316",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "iSCSI",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-35",
        "from": "srvsw",
        "to": "bkp",
        "width": 5.8,
        "color": "#f97316",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "Backup",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-36",
        "from": "core1",
        "to": "dist1",
        "width": 4.7,
        "color": "#06b6d4",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10G",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-37",
        "from": "core2",
        "to": "dist2",
        "width": 4.7,
        "color": "#06b6d4",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "10G",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-38",
        "from": "core1",
        "to": "dist2",
        "width": 4.7,
        "color": "#06b6d4",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-39",
        "from": "core2",
        "to": "dist1",
        "width": 4.7,
        "color": "#06b6d4",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-40",
        "from": "core2",
        "to": "wlc",
        "width": 4.7,
        "color": "#8b5cf6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "VLAN 10",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-41",
        "from": "core2",
        "to": "pbx",
        "width": 4.7,
        "color": "#ec4899",
        "direction": "none",
        "type": "main",
        "notes": [
          "Voice VLAN 40"
        ],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-42",
        "from": "pbx",
        "to": "sip",
        "width": 4.7,
        "color": "#ec4899",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "label": "SIP over TLS",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-43",
        "from": "dist1",
        "to": "acc1a",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-44",
        "from": "dist1",
        "to": "acc1b",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-45",
        "from": "dist2",
        "to": "acc2a",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-46",
        "from": "dist2",
        "to": "acc2b",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-47",
        "from": "acc1a",
        "to": "pcs",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-48",
        "from": "acc1b",
        "to": "phones",
        "width": 4.7,
        "color": "#ec4899",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-49",
        "from": "acc2a",
        "to": "printer",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-50",
        "from": "acc2b",
        "to": "laptops",
        "width": 4.7,
        "color": "#14b8a6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-51",
        "from": "acc2b",
        "to": "ap1",
        "width": 4.7,
        "color": "#8b5cf6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "g1/0/47",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "PoE",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-52",
        "from": "wlc",
        "to": "ap2",
        "width": 4.7,
        "color": "#8b5cf6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dotted",
        "routing": "straight",
        "label": "CAPWAP",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-hq-53",
        "from": "wlc",
        "to": "ap3",
        "width": 4.7,
        "color": "#8b5cf6",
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
        "id": "edge-hq-54",
        "from": "wlc",
        "to": "ap1",
        "width": 4.7,
        "color": "#8b5cf6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dotted",
        "routing": "straight",
        "_pairIndex": 0,
        "_pairTotal": 1
      }
    ]
  },
  "rectData": {
    "list": [
      {
        "id": "rect-hq-4",
        "x": 150,
        "y": 466,
        "width": 1034,
        "height": 1045,
        "color": "#3b82f6",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-hq-7",
        "x": 2599,
        "y": 439,
        "width": 1251,
        "height": 605,
        "color": "#ef4444",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-hq-10",
        "x": 2599,
        "y": 1140,
        "width": 1251,
        "height": 523,
        "color": "#ec4899",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-hq-13",
        "x": 1157,
        "y": 1773,
        "width": 1306,
        "height": 577,
        "color": "#14b8a6",
        "style": "filled",
        "lineStyle": "dashed",
        "fillOpacity": 0.12,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-hq-16",
        "x": 2599,
        "y": 1773,
        "width": 1251,
        "height": 577,
        "color": "#8b5cf6",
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
        "id": "text-hq-1",
        "x": 177,
        "y": 260,
        "content": "Larkspur Logistics HQ",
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
        "id": "text-hq-2",
        "x": 177,
        "y": 329,
        "content": "Internet edge, DMZ, core, server room, Wi Fi and voice",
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
        "id": "text-hq-5",
        "x": 183,
        "y": 530,
        "content": "Server Room",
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
        "id": "text-hq-6",
        "x": 183,
        "y": 582,
        "content": "VLAN 20  10.20.20.0/24",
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
        "id": "text-hq-8",
        "x": 2631,
        "y": 502,
        "content": "DMZ  VLAN 100",
        "fontSize": 41,
        "color": "#ef4444",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-hq-9",
        "x": 2631,
        "y": 554,
        "content": "203.0.113.0/29 published services",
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
        "id": "text-hq-11",
        "x": 2631,
        "y": 1203,
        "content": "Wi Fi and Voice",
        "fontSize": 41,
        "color": "#ec4899",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-hq-12",
        "x": 2631,
        "y": 1256,
        "content": "Controllers and call control",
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
        "id": "text-hq-14",
        "x": 1189,
        "y": 1836,
        "content": "Floors 1 and 2",
        "fontSize": 41,
        "color": "#14b8a6",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-hq-15",
        "x": 1189,
        "y": 1888,
        "content": "User VLAN 30, voice VLAN 40, print VLAN 50",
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
        "id": "text-hq-17",
        "x": 2631,
        "y": 1836,
        "content": "Access Points",
        "fontSize": 41,
        "color": "#8b5cf6",
        "fontWeight": "bold",
        "fontStyle": "normal",
        "textAlign": "start",
        "textDecoration": "none",
        "bgColor": "#000000",
        "bgEnabled": false,
        "opacity": 1
      },
      {
        "id": "text-hq-18",
        "x": 2631,
        "y": 1888,
        "content": "Corporate, guest and IoT SSIDs",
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
        "id": "text-hq-55",
        "x": 544,
        "y": 1704,
        "content": "Site summary",
        "fontSize": 33,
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
        "id": "text-hq-56",
        "x": 544,
        "y": 1759,
        "content": "VLAN 10  Management\nVLAN 20  Servers\nVLAN 30  Users\nVLAN 40  Voice\nVLAN 50  Printers\nVLAN 100  DMZ\n\n220 staff, 2 floors, 18 APs",
        "fontSize": 24,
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
  "imageData": {
    "list": [
      {
        "id": "img-hq-3",
        "name": "Company badge",
        "x": 3210.5,
        "y": 151.5,
        "width": 639,
        "height": 229,
        "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMjAwIiB2aWV3Qm94PSIwIDAgNTYwIDIwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIxOTYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMDAiIGN5PSIxMDAiIHI9IjY0IiBmaWxsPSIjZjU5ZTBiIiBvcGFjaXR5PSIwLjE4IiBzdHJva2U9IiNmNTllMGIiIHN0cm9rZS13aWR0aD0iNiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTI0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iNjgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmNTllMGIiIHRleHQtYW5jaG9yPSJtaWRkbGUiPkw8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSI5NiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjQwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5Ij5MYXJrc3B1ciBMb2dpc3RpY3M8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSIxNDIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyNCIgZmlsbD0iIzk0YTNiOCI+SFEgbmV0d29yaywgMjIwIHN0YWZmPC90ZXh0Pjwvc3ZnPg==",
        "opacity": 1,
        "border": "none",
        "shadow": "none",
        "notes": [],
        "baseWidth": 639,
        "baseHeight": 229
      }
    ]
  },
  "edgeLegend": {
    "#22c55e": "ISP A fiber",
    "#eab308": "ISP B coax",
    "#f43f5e": "HA and state sync",
    "#3b82f6": "40G and 10G core",
    "#06b6d4": "10G distribution",
    "#14b8a6": "1G and PoE access",
    "#ef4444": "DMZ",
    "#f97316": "Storage network",
    "#8b5cf6": "Wireless",
    "#ec4899": "Voice VLAN 40"
  },
  "zoneLegend": {
    "#3b82f6": "Wi Fi coverage",
    "#f59e0b": "Camera view"
  },
  "zonePresets": {},
  "nodePositions": {
    "ispa": {
      "x": 1320,
      "y": 315
    },
    "ispb": {
      "x": 2136,
      "y": 315
    },
    "fw1": {
      "x": 1320,
      "y": 673
    },
    "fw2": {
      "x": 2136,
      "y": 673
    },
    "core1": {
      "x": 1320,
      "y": 1030
    },
    "core2": {
      "x": 2136,
      "y": 1030
    },
    "dmzsw": {
      "x": 3388,
      "y": 783
    },
    "web": {
      "x": 3007,
      "y": 645
    },
    "mail": {
      "x": 3741,
      "y": 645
    },
    "rproxy": {
      "x": 3007,
      "y": 920
    },
    "vpn": {
      "x": 3741,
      "y": 920
    },
    "hv1": {
      "x": 340,
      "y": 1003
    },
    "hv2": {
      "x": 667,
      "y": 1003
    },
    "hv3": {
      "x": 993,
      "y": 1003
    },
    "dc01": {
      "x": 340,
      "y": 686
    },
    "fs01": {
      "x": 667,
      "y": 686
    },
    "erp01": {
      "x": 993,
      "y": 686
    },
    "srvsw": {
      "x": 667,
      "y": 1333
    },
    "san": {
      "x": 340,
      "y": 1333
    },
    "bkp": {
      "x": 993,
      "y": 1333
    },
    "dist1": {
      "x": 1524,
      "y": 1388
    },
    "dist2": {
      "x": 1932,
      "y": 1388
    },
    "wlc": {
      "x": 2816,
      "y": 1443
    },
    "pbx": {
      "x": 3224,
      "y": 1443
    },
    "sip": {
      "x": 3632,
      "y": 1443
    },
    "acc1a": {
      "x": 1320,
      "y": 2006
    },
    "acc1b": {
      "x": 1646,
      "y": 2006
    },
    "acc2a": {
      "x": 1973,
      "y": 2006
    },
    "acc2b": {
      "x": 2299,
      "y": 2006
    },
    "pcs": {
      "x": 1320,
      "y": 2226
    },
    "phones": {
      "x": 1646,
      "y": 2226
    },
    "printer": {
      "x": 1973,
      "y": 2226
    },
    "laptops": {
      "x": 2299,
      "y": 2226
    },
    "ap1": {
      "x": 2816,
      "y": 2075
    },
    "ap2": {
      "x": 3197,
      "y": 2075
    },
    "ap3": {
      "x": 3578,
      "y": 2075
    }
  },
  "nodeSizes": {
    "ispa": 82,
    "ispb": 82,
    "fw1": 73,
    "fw2": 73,
    "core1": 73,
    "core2": 73,
    "dmzsw": 63,
    "web": 60,
    "mail": 60,
    "rproxy": 60,
    "vpn": 60,
    "hv1": 63,
    "hv2": 63,
    "hv3": 63,
    "dc01": 52,
    "fs01": 52,
    "erp01": 52,
    "srvsw": 63,
    "san": 60,
    "bkp": 60,
    "dist1": 63,
    "dist2": 63,
    "wlc": 60,
    "pbx": 60,
    "sip": 63,
    "acc1a": 57,
    "acc1b": 57,
    "acc2a": 57,
    "acc2b": 57,
    "pcs": 46,
    "phones": 44,
    "printer": 46,
    "laptops": 46,
    "ap1": 54,
    "ap2": 54,
    "ap3": 54
  },
  "nodeStyles": {
    "ispa": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "earth"
        }
      }
    },
    "ispb": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "earth"
        }
      }
    },
    "fw1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "wall-fire"
        }
      }
    },
    "fw2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "wall-fire"
        }
      }
    },
    "core1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "core2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "dmzsw": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "web": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "web"
        }
      }
    },
    "mail": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "email-fast"
        }
      }
    },
    "rproxy": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "nginx"
        }
      }
    },
    "vpn": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "vpn"
        }
      }
    },
    "hv1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "server"
        }
      }
    },
    "hv2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "server"
        }
      }
    },
    "hv3": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "server"
        }
      }
    },
    "dc01": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "account-key"
        }
      }
    },
    "fs01": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "folder-network"
        }
      }
    },
    "erp01": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "application-cog"
        }
      }
    },
    "srvsw": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "san": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "database"
        }
      }
    },
    "bkp": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "backup-restore"
        }
      }
    },
    "dist1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "dist2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "wlc": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "router-wireless"
        }
      }
    },
    "pbx": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "phone-voip"
        }
      }
    },
    "sip": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "phone-classic"
        }
      }
    },
    "acc1a": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "acc1b": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "acc2a": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "acc2b": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "switch"
        }
      }
    },
    "pcs": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "desktop-classic"
        }
      }
    },
    "phones": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "deskphone"
        }
      }
    },
    "printer": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "printer"
        }
      }
    },
    "laptops": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "laptop"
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
    "ap3": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "access-point"
        }
      }
    }
  },
  "iconCache": {
    "mdi-earth": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-earth\" viewBox=\"0 0 24 24\"><path d=\"M17.9,17.39C17.64,16.59 16.89,16 16,16H15V13A1,1 0 0,0 14,12H8V10H10A1,1 0 0,0 11,9V7H13A2,2 0 0,0 15,5V4.59C17.93,5.77 20,8.64 20,12C20,14.08 19.2,15.97 17.9,17.39M11,19.93C7.05,19.44 4,16.08 4,12C4,11.38 4.08,10.78 4.21,10.21L9,15V16A2,2 0 0,0 11,18M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12A10,10 0 0,0 12,2Z\"/></svg>",
    "mdi-wall-fire": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-wall-fire\" viewBox=\"0 0 24 24\"><path d=\"M22.14 15.34L22.12 15.35C22.35 15.63 22.55 15.94 22.7 16.27L22.79 16.46C23.5 18.15 23 20.1 21.69 21.32C20.5 22.41 18.84 22.7 17.3 22.5C15.84 22.32 14.5 21.4 13.73 20.13C13.5 19.74 13.3 19.3 13.2 18.85C13.07 18.5 13.03 18.12 13 17.75C12.91 16.15 13.55 14.45 14.76 13.45C14.21 14.66 14.34 16.17 15.15 17.22L15.26 17.35C15.4 17.47 15.57 17.5 15.73 17.44C15.88 17.38 16 17.23 16 17.07L15.93 16.83C15.05 14.5 15.79 11.8 17.66 10.27C18.17 9.85 18.8 9.47 19.46 9.3C18.78 10.66 19 12.44 20.09 13.5C20.55 14 21.11 14.29 21.58 14.73L22.14 15.34M19.86 20L19.85 19.97C20.3 19.58 20.55 18.91 20.53 18.31L20.5 18C20.3 17 19.43 16.66 18.87 15.93L18.44 15.15C18.22 15.65 18.2 16.12 18.29 16.66C18.39 17.23 18.61 17.72 18.5 18.31C18.34 18.96 17.83 19.61 16.94 19.82C17.44 20.31 18.25 20.7 19.06 20.42C19.32 20.35 19.65 20.16 19.86 20M3 16H11.06L11 17C11 18.41 11.36 19.73 12 20.88V21H3V16M2 10H8V15H2V10M9 10H15V10.07C13.17 11.13 11.79 12.9 11.25 15H9V10M3 4H11V9H3V4M12 4H21V9H12V4Z\"/></svg>",
    "mdi-switch": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-switch\" viewBox=\"0 0 24 24\"><path d=\"M13,18H14A1,1 0 0,1 15,19H22V21H15A1,1 0 0,1 14,22H10A1,1 0 0,1 9,21H2V19H9A1,1 0 0,1 10,18H11V16H8A1,1 0 0,1 7,15V3A1,1 0 0,1 8,2H16A1,1 0 0,1 17,3V15A1,1 0 0,1 16,16H13V18M13,6H14V4H13V6M9,4V6H11V4H9M9,8V10H11V8H9M9,12V14H11V12H9Z\"/></svg>",
    "mdi-web": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-web\" viewBox=\"0 0 24 24\"><path d=\"M16.36,14C16.44,13.34 16.5,12.68 16.5,12C16.5,11.32 16.44,10.66 16.36,10H19.74C19.9,10.64 20,11.31 20,12C20,12.69 19.9,13.36 19.74,14M14.59,19.56C15.19,18.45 15.65,17.25 15.97,16H18.92C17.96,17.65 16.43,18.93 14.59,19.56M14.34,14H9.66C9.56,13.34 9.5,12.68 9.5,12C9.5,11.32 9.56,10.65 9.66,10H14.34C14.43,10.65 14.5,11.32 14.5,12C14.5,12.68 14.43,13.34 14.34,14M12,19.96C11.17,18.76 10.5,17.43 10.09,16H13.91C13.5,17.43 12.83,18.76 12,19.96M8,8H5.08C6.03,6.34 7.57,5.06 9.4,4.44C8.8,5.55 8.35,6.75 8,8M5.08,16H8C8.35,17.25 8.8,18.45 9.4,19.56C7.57,18.93 6.03,17.65 5.08,16M4.26,14C4.1,13.36 4,12.69 4,12C4,11.31 4.1,10.64 4.26,10H7.64C7.56,10.66 7.5,11.32 7.5,12C7.5,12.68 7.56,13.34 7.64,14M12,4.03C12.83,5.23 13.5,6.57 13.91,8H10.09C10.5,6.57 11.17,5.23 12,4.03M18.92,8H15.97C15.65,6.75 15.19,5.55 14.59,4.44C16.43,5.07 17.96,6.34 18.92,8M12,2C6.47,2 2,6.5 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12A10,10 0 0,0 12,2Z\"/></svg>",
    "mdi-email-fast": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-email-fast\" viewBox=\"0 0 24 24\"><path d=\"M22 5.5H9C7.9 5.5 7 6.4 7 7.5V16.5C7 17.61 7.9 18.5 9 18.5H22C23.11 18.5 24 17.61 24 16.5V7.5C24 6.4 23.11 5.5 22 5.5M22 9.17L15.5 12.5L9 9.17V7.5L15.5 10.81L22 7.5V9.17M5 16.5C5 16.67 5.03 16.83 5.05 17H1C.448 17 0 16.55 0 16S.448 15 1 15H5V16.5M3 7H5.05C5.03 7.17 5 7.33 5 7.5V9H3C2.45 9 2 8.55 2 8S2.45 7 3 7M1 12C1 11.45 1.45 11 2 11H5V13H2C1.45 13 1 12.55 1 12Z\"/></svg>",
    "selfhst-nginx": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"nginx\"><path d=\"m255 0h1.2c6.1 2.9 12 6.1 17.8 9.7 66.2 38.1 132.4 76.1 198.6 114.2 5.2 2.8 8.2 8.5 7.6 14.4-.1 80.3 0 160.5-.1 240.7-.9 3.8-3.2 7.2-6.5 9.3L262.4 509.8c-3.5 2.7-8.2 2.9-12 .7-70.5-40.4-140.9-80.9-211.3-121.5-4.7-2.2-7.6-7-7.3-12.2V136.1c-.4-5.1 2.4-10 7.1-12.3 66.1-37.9 132.2-76 198.3-114 5.9-3.4 11.7-6.9 17.8-9.8\" fill=\"#019639\"/><path d=\"m123.7 156.1v198.6c-.2 7.4 2.6 14.6 7.8 19.9 10.1 10 25.8 11.5 37.7 3.8 7.8-5.3 12.5-14.2 12.5-23.6 0-47.9-.1-95.8 0-143.7 43.7 52.3 87.5 104.5 131.3 156.7 12.4 12.5 30.3 17.9 47.5 14.3 12.3-2.4 21.6-12.6 22.9-25.1.1-67.6.1-135.1 0-202.6-1.4-15.9-15.4-27.7-31.3-26.3-14 1.2-25.1 12.3-26.3 26.3 0 48.7-.3 97.3 0 146-42.9-50.6-85.3-101.6-128-152.4-11.5-14.7-30-22.1-48.4-19.2-14.2 1.4-25.1 13.1-25.7 27.3\" fill=\"#fff\"/></svg>",
    "mdi-vpn": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-vpn\" viewBox=\"0 0 24 24\"><path d=\"M9,5H15L12,8L9,5M10.5,14.66C10.2,15 10,15.5 10,16A2,2 0 0,0 12,18A2,2 0 0,0 14,16C14,15.45 13.78,14.95 13.41,14.59L14.83,13.17C15.55,13.9 16,14.9 16,16A4,4 0 0,1 12,20A4,4 0 0,1 8,16C8,14.93 8.42,13.96 9.1,13.25L9.09,13.24L16.17,6.17V6.17C16.89,5.45 17.89,5 19,5A4,4 0 0,1 23,9A4,4 0 0,1 19,13C17.9,13 16.9,12.55 16.17,11.83L17.59,10.41C17.95,10.78 18.45,11 19,11A2,2 0 0,0 21,9A2,2 0 0,0 19,7C18.45,7 17.95,7.22 17.59,7.59L10.5,14.66M6.41,7.59C6.05,7.22 5.55,7 5,7A2,2 0 0,0 3,9A2,2 0 0,0 5,11C5.55,11 6.05,10.78 6.41,10.41L7.83,11.83C7.1,12.55 6.1,13 5,13A4,4 0 0,1 1,9A4,4 0 0,1 5,5C6.11,5 7.11,5.45 7.83,6.17V6.17L10.59,8.93L9.17,10.35L6.41,7.59Z\"/></svg>",
    "mdi-server": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-server\" viewBox=\"0 0 24 24\"><path d=\"M4,1H20A1,1 0 0,1 21,2V6A1,1 0 0,1 20,7H4A1,1 0 0,1 3,6V2A1,1 0 0,1 4,1M4,9H20A1,1 0 0,1 21,10V14A1,1 0 0,1 20,15H4A1,1 0 0,1 3,14V10A1,1 0 0,1 4,9M4,17H20A1,1 0 0,1 21,18V22A1,1 0 0,1 20,23H4A1,1 0 0,1 3,22V18A1,1 0 0,1 4,17M9,5H10V3H9V5M9,13H10V11H9V13M9,21H10V19H9V21M5,3V5H7V3H5M5,11V13H7V11H5M5,19V21H7V19H5Z\"/></svg>",
    "mdi-account-key": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-account-key\" viewBox=\"0 0 24 24\"><path d=\"M11 10V12H9V14H7V12H5.8C5.4 13.2 4.3 14 3 14C1.3 14 0 12.7 0 11S1.3 8 3 8C4.3 8 5.4 8.8 5.8 10H11M3 10C2.4 10 2 10.4 2 11S2.4 12 3 12 4 11.6 4 11 3.6 10 3 10M16 14C18.7 14 24 15.3 24 18V20H8V18C8 15.3 13.3 14 16 14M16 12C13.8 12 12 10.2 12 8S13.8 4 16 4 20 5.8 20 8 18.2 12 16 12Z\"/></svg>",
    "mdi-folder-network": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-folder-network\" viewBox=\"0 0 24 24\"><path d=\"M3,15V5A2,2 0 0,1 5,3H11L13,5H19A2,2 0 0,1 21,7V15A2,2 0 0,1 19,17H13V19H14A1,1 0 0,1 15,20H22V22H15A1,1 0 0,1 14,23H10A1,1 0 0,1 9,22H2V20H9A1,1 0 0,1 10,19H11V17H5A2,2 0 0,1 3,15Z\"/></svg>",
    "mdi-application-cog": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-application-cog\" viewBox=\"0 0 24 24\"><path d=\"M21.7 18.6V17.6L22.8 16.8C22.9 16.7 23 16.6 22.9 16.5L21.9 14.8C21.9 14.7 21.7 14.7 21.6 14.7L20.4 15.2C20.1 15 19.8 14.8 19.5 14.7L19.3 13.4C19.3 13.3 19.2 13.2 19.1 13.2H17.1C16.9 13.2 16.8 13.3 16.8 13.4L16.6 14.7C16.3 14.9 16.1 15 15.8 15.2L14.6 14.7C14.5 14.7 14.4 14.7 14.3 14.8L13.3 16.5C13.3 16.6 13.3 16.7 13.4 16.8L14.5 17.6V18.6L13.4 19.4C13.3 19.5 13.2 19.6 13.3 19.7L14.3 21.4C14.4 21.5 14.5 21.5 14.6 21.5L15.8 21C16 21.2 16.3 21.4 16.6 21.5L16.8 22.8C16.9 22.9 17 23 17.1 23H19.1C19.2 23 19.3 22.9 19.3 22.8L19.5 21.5C19.8 21.3 20 21.2 20.3 21L21.5 21.4C21.6 21.4 21.7 21.4 21.8 21.3L22.8 19.6C22.9 19.5 22.9 19.4 22.8 19.4L21.7 18.6M18 19.5C17.2 19.5 16.5 18.8 16.5 18S17.2 16.5 18 16.5 19.5 17.2 19.5 18 18.8 19.5 18 19.5M11 18C11 14.1 14.1 11 18 11C20 11 21.7 11.8 23 13.1V4C23 2.9 22.1 2 21 2H3C1.9 2 1 2.9 1 4V20C1 21.1 1.9 22 3 22H12.3C11.5 20.9 11 19.5 11 18M3 4H21V7H3V4Z\"/></svg>",
    "mdi-database": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-database\" viewBox=\"0 0 24 24\"><path d=\"M12,3C7.58,3 4,4.79 4,7C4,9.21 7.58,11 12,11C16.42,11 20,9.21 20,7C20,4.79 16.42,3 12,3M4,9V12C4,14.21 7.58,16 12,16C16.42,16 20,14.21 20,12V9C20,11.21 16.42,13 12,13C7.58,13 4,11.21 4,9M4,14V17C4,19.21 7.58,21 12,21C16.42,21 20,19.21 20,17V14C20,16.21 16.42,18 12,18C7.58,18 4,16.21 4,14Z\"/></svg>",
    "mdi-backup-restore": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-backup-restore\" viewBox=\"0 0 24 24\"><path d=\"M12,3A9,9 0 0,0 3,12H0L4,16L8,12H5A7,7 0 0,1 12,5A7,7 0 0,1 19,12A7,7 0 0,1 12,19C10.5,19 9.09,18.5 7.94,17.7L6.5,19.14C8.04,20.3 9.94,21 12,21A9,9 0 0,0 21,12A9,9 0 0,0 12,3M14,12A2,2 0 0,0 12,10A2,2 0 0,0 10,12A2,2 0 0,0 12,14A2,2 0 0,0 14,12Z\"/></svg>",
    "mdi-router-wireless": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-router-wireless\" viewBox=\"0 0 24 24\"><path d=\"M20.2,5.9L21,5.1C19.6,3.7 17.8,3 16,3C14.2,3 12.4,3.7 11,5.1L11.8,5.9C13,4.8 14.5,4.2 16,4.2C17.5,4.2 19,4.8 20.2,5.9M19.3,6.7C18.4,5.8 17.2,5.3 16,5.3C14.8,5.3 13.6,5.8 12.7,6.7L13.5,7.5C14.2,6.8 15.1,6.5 16,6.5C16.9,6.5 17.8,6.8 18.5,7.5L19.3,6.7M19,13H17V9H15V13H5A2,2 0 0,0 3,15V19A2,2 0 0,0 5,21H19A2,2 0 0,0 21,19V15A2,2 0 0,0 19,13M8,18H6V16H8V18M11.5,18H9.5V16H11.5V18M15,18H13V16H15V18Z\"/></svg>",
    "mdi-phone-voip": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-phone-voip\" viewBox=\"0 0 24 24\"><path d=\"M13,17V19H14A1,1 0 0,1 15,20H22V22H15A1,1 0 0,1 14,23H10A1,1 0 0,1 9,22H2V20H9A1,1 0 0,1 10,19H11V17H13M23.7,7.67C23.88,7.85 24,8.09 24,8.37C24,8.65 23.89,8.9 23.71,9.08L21.23,11.56C21.05,11.74 20.8,11.85 20.5,11.85C20.25,11.85 20,11.75 19.82,11.57C19,10.84 18.13,10.21 17.15,9.72C16.82,9.56 16.59,9.21 16.59,8.82V5.72C15.14,5.25 13.59,5 12,5C10.4,5 8.85,5.25 7.4,5.73V8.83C7.4,9.23 7.17,9.57 6.84,9.73C5.87,10.22 4.97,10.84 4.18,11.58C4,11.75 3.75,11.86 3.5,11.86C3.2,11.86 2.95,11.75 2.77,11.57L0.29,9.09C0.11,8.91 0,8.66 0,8.38C0,8.1 0.11,7.85 0.29,7.67C3.34,4.78 7.46,3 12,3C16.53,3 20.65,4.78 23.7,7.67M11,10V15H10V10H11M12,10H15V13H13V15H12V10M14,12V11H13V12H14Z\"/></svg>",
    "mdi-phone-classic": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-phone-classic\" viewBox=\"0 0 24 24\"><path d=\"M12,3C7.46,3 3.34,4.78 0.29,7.67C0.11,7.85 0,8.1 0,8.38C0,8.66 0.11,8.91 0.29,9.09L2.77,11.57C2.95,11.75 3.2,11.86 3.5,11.86C3.75,11.86 4,11.75 4.18,11.58C4.97,10.84 5.87,10.22 6.84,9.73C7.17,9.57 7.4,9.23 7.4,8.83V5.73C8.85,5.25 10.39,5 12,5C13.59,5 15.14,5.25 16.59,5.72V8.82C16.59,9.21 16.82,9.56 17.15,9.72C18.13,10.21 19,10.84 19.82,11.57C20,11.75 20.25,11.85 20.5,11.85C20.8,11.85 21.05,11.74 21.23,11.56L23.71,9.08C23.89,8.9 24,8.65 24,8.37C24,8.09 23.88,7.85 23.7,7.67C20.65,4.78 16.53,3 12,3M9,7V10C9,10 3,15 3,18V22H21V18C21,15 15,10 15,10V7H13V9H11V7H9M12,12A4,4 0 0,1 16,16A4,4 0 0,1 12,20A4,4 0 0,1 8,16A4,4 0 0,1 12,12M12,13.5A2.5,2.5 0 0,0 9.5,16A2.5,2.5 0 0,0 12,18.5A2.5,2.5 0 0,0 14.5,16A2.5,2.5 0 0,0 12,13.5Z\"/></svg>",
    "mdi-desktop-classic": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-desktop-classic\" viewBox=\"0 0 24 24\"><path d=\"M6,2C4.89,2 4,2.89 4,4V12C4,13.11 4.89,14 6,14H18C19.11,14 20,13.11 20,12V4C20,2.89 19.11,2 18,2H6M6,4H18V12H6V4M4,15C2.89,15 2,15.89 2,17V20C2,21.11 2.89,22 4,22H20C21.11,22 22,21.11 22,20V17C22,15.89 21.11,15 20,15H4M8,17H20V20H8V17M9,17.75V19.25H13V17.75H9M15,17.75V19.25H19V17.75H15Z\"/></svg>",
    "mdi-deskphone": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-deskphone\" viewBox=\"0 0 24 24\"><path d=\"M5,3H19A2,2 0 0,1 21,5V19A2,2 0 0,1 19,21H5A2,2 0 0,1 3,19V5A2,2 0 0,1 5,3M15,5V19H19V5H15M5,5V9H13V5H5M5,11V13H7V11H5M8,11V13H10V11H8M11,11V13H13V11H11M5,14V16H7V14H5M8,14V16H10V14H8M11,14V16H13V14H11M11,17V19H13V17H11M8,17V19H10V17H8M5,17V19H7V17H5Z\"/></svg>",
    "mdi-printer": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-printer\" viewBox=\"0 0 24 24\"><path d=\"M18,3H6V7H18M19,12A1,1 0 0,1 18,11A1,1 0 0,1 19,10A1,1 0 0,1 20,11A1,1 0 0,1 19,12M16,19H8V14H16M19,8H5A3,3 0 0,0 2,11V17H6V21H18V17H22V11A3,3 0 0,0 19,8Z\"/></svg>",
    "mdi-laptop": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-laptop\" viewBox=\"0 0 24 24\"><path d=\"M4,6H20V16H4M20,18A2,2 0 0,0 22,16V6C22,4.89 21.1,4 20,4H4C2.89,4 2,4.89 2,6V16A2,2 0 0,0 4,18H0V20H24V18H20Z\"/></svg>",
    "mdi-access-point": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-access-point\" viewBox=\"0 0 24 24\"><path d=\"M4.93,4.93C3.12,6.74 2,9.24 2,12C2,14.76 3.12,17.26 4.93,19.07L6.34,17.66C4.89,16.22 4,14.22 4,12C4,9.79 4.89,7.78 6.34,6.34L4.93,4.93M19.07,4.93L17.66,6.34C19.11,7.78 20,9.79 20,12C20,14.22 19.11,16.22 17.66,17.66L19.07,19.07C20.88,17.26 22,14.76 22,12C22,9.24 20.88,6.74 19.07,4.93M7.76,7.76C6.67,8.85 6,10.35 6,12C6,13.65 6.67,15.15 7.76,16.24L9.17,14.83C8.45,14.11 8,13.11 8,12C8,10.89 8.45,9.89 9.17,9.17L7.76,7.76M16.24,7.76L14.83,9.17C15.55,9.89 16,10.89 16,12C16,13.11 15.55,14.11 14.83,14.83L16.24,16.24C17.33,15.15 18,13.65 18,12C18,10.35 17.33,8.85 16.24,7.76M12,10A2,2 0 0,0 10,12A2,2 0 0,0 12,14A2,2 0 0,0 14,12A2,2 0 0,0 12,10Z\"/></svg>",
    "mdi-shield-check": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-shield-check\" viewBox=\"0 0 24 24\"><path d=\"M10,17L6,13L7.41,11.59L10,14.17L16.59,7.58L18,9M12,1L3,5V11C3,16.55 6.84,21.74 12,23C17.16,21.74 21,16.55 21,11V5L12,1Z\"/></svg>",
    "mdi-signal-cellular-3": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-signal-cellular-3\" viewBox=\"0 0 24 24\"><path d=\"M21,4H16V20H21V4M14,9H9V20H14V9M7,14H2V20H7V14Z\"/></svg>",
    "mdi-router-network": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-router-network\" viewBox=\"0 0 24 24\"><path d=\"M5 9C3.9 9 3 9.9 3 11V15C3 16.11 3.9 17 5 17H11V19H10C9.45 19 9 19.45 9 20H2V22H9C9 22.55 9.45 23 10 23H14C14.55 23 15 22.55 15 22H22V20H15C15 19.45 14.55 19 14 19H13V17H19C20.11 17 21 16.11 21 15V11C21 9.9 20.11 9 19 9H5M6 12H8V14H6V12M9.5 12H11.5V14H9.5V12M13 12H15V14H13V12Z\"/></svg>",
    "mdi-cctv": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cctv\" viewBox=\"0 0 24 24\"><path d=\"M6.03 12.03L8.03 15.5L5.5 18.68L2 12.62L6.03 12.03M17 18V15.29C17.88 14.9 18.5 14.03 18.5 13C18.5 12.43 18.3 11.9 17.97 11.5L19.94 10.35C20.95 9.76 21.3 8.47 20.71 7.46L19.33 5.06C18.74 4.05 17.45 3.7 16.44 4.28L8.31 9C7.36 9.53 7.03 10.75 7.58 11.71L9.08 14.31C9.63 15.26 10.86 15.59 11.81 15.04L13.69 13.96C13.94 14.55 14.41 15.03 15 15.29V18C15 19.1 15.9 20 17 20H22V18H17Z\"/></svg>",
    "mdi-cached": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cached\" viewBox=\"0 0 24 24\"><path d=\"M19,8L15,12H18A6,6 0 0,1 12,18C11,18 10.03,17.75 9.2,17.3L7.74,18.76C8.97,19.54 10.43,20 12,20A8,8 0 0,0 20,12H23M6,12A6,6 0 0,1 12,6C13,6 13.97,6.25 14.8,6.7L16.26,5.24C15.03,4.46 13.57,4 12,4A8,8 0 0,0 4,12H1L5,16L9,12\"/></svg>",
    "mdi-sim": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-sim\" viewBox=\"0 0 24 24\"><path d=\"M20,4A2,2 0 0,0 18,2H10L4,8V20A2,2 0 0,0 6,22H18C19.11,22 20,21.1 20,20V4M9,19H7V17H9V19M17,19H15V17H17V19M9,15H7V11H9V15M13,19H11V15H13V19M13,13H11V11H13V13M17,15H15V11H17V15Z\"/></svg>",
    "mdi-shield-lock": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-shield-lock\" viewBox=\"0 0 24 24\"><path d=\"M12,1L3,5V11C3,16.55 6.84,21.74 12,23C17.16,21.74 21,16.55 21,11V5L12,1M12,7C13.4,7 14.8,8.1 14.8,9.5V11C15.4,11 16,11.6 16,12.3V15.8C16,16.4 15.4,17 14.7,17H9.2C8.6,17 8,16.4 8,15.7V12.2C8,11.6 8.6,11 9.2,11V9.5C9.2,8.1 10.6,7 12,7M12,8.2C11.2,8.2 10.5,8.7 10.5,9.5V11H13.5V9.5C13.5,8.7 12.8,8.2 12,8.2Z\"/></svg>",
    "mdi-cassette": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cassette\" viewBox=\"0 0 24 24\"><path d=\"M4,5A2,2 0 0,0 2,7V17A2,2 0 0,0 4,19H6L7,17H17L18,19H20A2,2 0 0,0 22,17V7A2,2 0 0,0 20,5H4M6.5,10A1.5,1.5 0 0,1 8,11.5A1.5,1.5 0 0,1 6.5,13A1.5,1.5 0 0,1 5,11.5A1.5,1.5 0 0,1 6.5,10M9,10H15V13H9V10M17.5,10A1.5,1.5 0 0,1 19,11.5A1.5,1.5 0 0,1 17.5,13A1.5,1.5 0 0,1 16,11.5A1.5,1.5 0 0,1 17.5,10Z\"/></svg>",
    "selfhst-kubernetes": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"kubernetes\"><path d=\"m254.2 7.6c-4.5.2-9 1.4-13 3.3l-178 85c-9.3 4.5-16.1 12.9-18.4 22.9L.9 309.8c-2 8.9-.4 18.2 4.6 25.9.6.9 1.2 1.8 1.9 2.7l123.2 153.2c6.5 8 16.3 12.7 26.6 12.7h197.6c10.4 0 20.1-4.7 26.6-12.7l123.2-153.2c6.5-8 8.9-18.5 6.6-28.6l-44-191c-2.3-10-9.1-18.4-18.4-22.9l-178-85c-5.2-2.4-10.9-3.5-16.6-3.3\" fill=\"#326ce5\"/><path d=\"m263.6 76.1q-3.1-3.5-7.6-3.5t-7.7 3.5q-3.1 3.5-3.1 8.4v.3.9q-.1 1.3 0 1.8 0 2.5.9 6.8l.6 3.3q1.6 13.3 1.2 19.3-.7 2.8-3.5 5.4l-.3 4.5q-9.5.7-19.2 3-41 9.3-69.6 39.7-.7-.4-2.4-1.7-1.1-.7-1.3-.9h-.1q-.2 0-.5.1-3.5.5-5.7-.7-4.8-3.2-14.2-12.8l-.2-.2q-.7-.8-2-2.3-3-3.4-5-5.1-.5-.5-1.9-1.5-.4-.3-.5-.4-3.3-2.7-7.5-2.8-5.4-.2-8.6 3.8-2.8 3.5-2 8.2.8 4.6 4.6 7.7h.1l.1.1q.5.4 1.4 1.1.6.5.8.7 2 1.4 5.7 3.4 2.1 1.2 3.1 1.8 11.5 7 15.8 11.1 1.4 1.5 2 5.6.1.3.1.4v.1l3.3 3q-13.9 20.9-19.5 45.4-5.8 25-2.1 50.6l-4.5 1.3q-.2.3-.6.8-2.5 3.2-3.9 3.8-6.1 1.8-19.1 3.1-1.2.1-3.6.2-4.2.1-6.6.6l-2.8.7h-.3q-4.8 1.1-7.5 5-2.6 3.8-1.6 8.1t5 6.6 8.8 1.3h.2q.1 0 .2-.1.4-.1 1.2-.2 1.1-.3 1.6-.4 2.5-.7 6.7-2.5 1.9-.8 2.9-1.2 12.9-4.6 18.6-5.5 2.1-.1 5.6 2 .3.1.4.2h.1l4.5-.8q7.9 24.5 24.1 44.4 15.7 19.5 37.2 32.3l-1.8 4.5q1.5 4 .9 6-2.2 5.6-9.6 17.2-.6.9-1.8 2.5-2.7 3.7-3.9 6-1 2-1.4 2.9-2.1 4.5-.7 9 1.3 4.4 5.2 6.3 4.1 1.9 8.4.2 4.4-1.8 6.5-6.2.1-.2.3-.7.8-1.4 1-2.1 1-2.2 2.1-6.3.6-2.2 1-3.5.8-2 2.3-6.2 3.2-9.6 5.9-12.8 1.2-1.4 4.5-2.2h.1l2.4-4.3q39 14.9 79.9 5.7 8.8-1.9 18.2-5.4.4.5 1.1 1.8 1 1.8 1.2 2.2h.1q.2.1.7.3 3.2.9 4.6 3 3 5.1 7.3 17.8.4 1.3 1 3.7 1.1 3.9 2.1 6.1.2.7 1 2.1.2.5.3.7 2.1 4.4 6.5 6.2 4.3 1.8 8.4-.2 4-1.9 5.3-6.4t-.8-8.9l-.7-1.4q-.5-1.1-.7-1.5-1.1-2.1-3.6-5.4-1.4-2-2.1-3.1l-.3-.4q-7.1-11.3-9.1-16.4-.8-2.4.5-5.6.2-.4.3-.7v-.1q-.3-.3-1.2-2.8-.4-1-.5-1.3 21.9-13 37.8-33.2 15.8-19.9 23.5-44.1 3.2.5 4.5.8h.1q.1-.1.4-.3 2.9-2.1 5.5-1.9 5.8.8 18.6 5.5 1 .4 2.9 1.3 4.1 1.7 6.7 2.4.5.1 1.6.4.8.1 1.2.2.1.1.2.1h.2q4.8 1.1 8.8-1.2 4.1-2.4 5-6.7 1-4.3-1.6-8.1-2.7-3.9-7.5-5-.3-.1-1-.3-1.5-.4-2.1-.4-2.4-.5-6.6-.6-2.4-.1-3.6-.2-.5-.1-1.2-.2-12.7-1.3-17.9-2.9-1.9-.8-4.2-4.1-.2-.3-.3-.5l-4.3-1.3q3.4-24.9-2.2-49.6-5.7-25-19.9-46.1.4-.4 1.5-1.4 1.8-1.5 2.2-1.9v-.1q.1-.3.1-.9.2-3.3 1.9-5 4.2-4 15.8-11.1 1-.6 3.2-1.8 3.7-1.9 5.7-3.4.6-.4 1.9-1.6.2-.2.4-.3 3.8-3.1 4.6-7.7.8-4.7-2-8.2t-7.5-3.7q-4.7-.3-8.6 2.7-.3.3-1.2 1l-1.2.9q-1.9 1.6-4.6 4.8-1.5 1.7-2.4 2.6l-1.6 1.6q-8.5 8.5-12.8 11.4-1.8 1.1-5.9.7h-.5l-4.1 2.8q-17.4-18.2-40.1-29.2-23-11.2-48.2-13.4 0-.6-.1-2-.1-2.2-.2-2.7v-.1q-.2-.1-.5-.5-2.6-2.3-3-4.7-.5-5.5 1.1-18.5l.1-.8q.2-1.2.6-3.5.8-4.2.9-6.6v-3q.2-5-2.8-8.5m52.9 96.6c-8-5.3-16.8-9.6-26-12.7q-10.1-3.2-21-4.6l3.2 55.8q0 2.9 2 5.3 2.4 2.9 6.1 3.4t6.6-1.7h.1l.2.1 45.3-32.2q-7.8-7.7-16.5-13.4m-74-17.3q-6.3.9-11.2 1.9-30.4 6.9-52.7 28.7l45.6 32.4h.1.1q2.4 1.8 5.4 1.8 3.8 0 6.5-2.6 2.6-2.6 2.8-6.3v-.1l.2-.1zm-80.7 51.7q-6.7 11.1-10.6 22.7c-2.3 6.7-3.8 13.7-4.7 20.7q-1.5 12.5-.1 25.6l53.4-15.4v-.2h.1q2.9-.8 4.8-3.2 2.3-2.9 2-6.6-.4-3.7-3.2-6.1v-.2zm188.1.1-41.5 37.1v.1q-2.2 1.9-3 4.9-.8 3.7 1.1 6.9 2 3.2 5.5 4.2h.1v.2l53.7 15.4q1.8-17.7-2.3-35.5-4.1-17.7-13.6-33.3m-102.4 40.1-10.6 13.2 3.8 16.5 15.3 7.4 15.3-7.4 3.8-16.5-10.7-13.2zm85.1 97.7c7.2-7 13.5-14.9 18.6-23.5q5.2-8.9 8.8-19.1l-55.3-9.4-.1.1q-.7-.2-2.2-.2-2.1.2-3.3 1-3.4 1.6-4.8 5.1-1.3 3.5.2 7l-.1.1 21.5 51.8q9.1-5.8 16.7-12.9m-168.7-19.5c3.8 5.8 8.2 11.2 13 16.2q8.7 8.8 19.6 15.9l21.3-51.3-.2-.2q1.2-3.1.5-5.8-.8-3.1-3.3-5.1t-5.6-2.1q-.6 0-1.8.2l-.1-.1-54.8 9.3q4.5 12.4 11.4 23m91.7-9.8q2.3-.1 4.3.9 2.8 1.3 4.2 4h.2l27 48.8q-5.2 1.8-10.6 3-30.6 6.9-59.9-3.1l26.9-48.7q2.7-4.7 7.9-4.9\" fill=\"#fff\" fill-rule=\"evenodd\"/></svg>",
    "mdi-expansion-card": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-expansion-card\" viewBox=\"0 0 24 24\"><path d=\"M2,7V8.5H3V17H4.5V7C3.7,7 2.8,7 2,7M6,7V7L6,16H7V17H14V16H22V7H6M17.5,9A2.5,2.5 0 0,1 20,11.5A2.5,2.5 0 0,1 17.5,14A2.5,2.5 0 0,1 15,11.5A2.5,2.5 0 0,1 17.5,9Z\"/></svg>",
    "mdi-console": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-console\" viewBox=\"0 0 24 24\"><path d=\"M20,19V7H4V19H20M20,3A2,2 0 0,1 22,5V19A2,2 0 0,1 20,21H4A2,2 0 0,1 2,19V5C2,3.89 2.9,3 4,3H20M13,17V15H18V17H13M9.58,13L5.57,9H8.4L11.7,12.3C12.09,12.69 12.09,13.33 11.7,13.72L8.42,17H5.59L9.58,13Z\"/></svg>",
    "mdi-transit-connection-variant": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-transit-connection-variant\" viewBox=\"0 0 24 24\"><path d=\"M18,11H14.82C14.4,9.84 13.3,9 12,9C10.7,9 9.6,9.84 9.18,11H6C5.67,11 4,10.9 4,9V8C4,6.17 5.54,6 6,6H16.18C16.6,7.16 17.7,8 19,8A3,3 0 0,0 22,5A3,3 0 0,0 19,2C17.7,2 16.6,2.84 16.18,4H6C4.39,4 2,5.06 2,8V9C2,11.94 4.39,13 6,13H9.18C9.6,14.16 10.7,15 12,15C13.3,15 14.4,14.16 14.82,13H18C18.33,13 20,13.1 20,15V16C20,17.83 18.46,18 18,18H7.82C7.4,16.84 6.3,16 5,16A3,3 0 0,0 2,19A3,3 0 0,0 5,22C6.3,22 7.4,21.16 7.82,20H18C19.61,20 22,18.93 22,16V15C22,12.07 19.61,11 18,11M19,4A1,1 0 0,1 20,5A1,1 0 0,1 19,6A1,1 0 0,1 18,5A1,1 0 0,1 19,4M5,20A1,1 0 0,1 4,19A1,1 0 0,1 5,18A1,1 0 0,1 6,19A1,1 0 0,1 5,20Z\"/></svg>",
    "mdi-safe": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-safe\" viewBox=\"0 0 24 24\"><path d=\"M4,4A2,2 0 0,0 2,6V17A2,2 0 0,0 4,19V20H6V19H17V20H19V19A2,2 0 0,0 21,17V16H22V14H21V9H22V7H21V6A2,2 0 0,0 19,4H4M4,6H19V17H4V6M13.5,7.5A4,4 0 0,0 9.5,11.5A4,4 0 0,0 13.5,15.5A4,4 0 0,0 17.5,11.5A4,4 0 0,0 13.5,7.5M5,9V14H7V9H5M13.5,9.5A2,2 0 0,1 15.5,11.5A2,2 0 0,1 13.5,13.5A2,2 0 0,1 11.5,11.5A2,2 0 0,1 13.5,9.5Z\"/></svg>",
    "mdi-monitor-dashboard": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-monitor-dashboard\" viewBox=\"0 0 24 24\"><path d=\"M21,16V4H3V16H21M21,2A2,2 0 0,1 23,4V16A2,2 0 0,1 21,18H14V20H16V22H8V20H10V18H3C1.89,18 1,17.1 1,16V4C1,2.89 1.89,2 3,2H21M5,6H14V11H5V6M15,6H19V8H15V6M19,9V14H15V9H19M5,12H9V14H5V12M10,12H14V14H10V12Z\"/></svg>",
    "mdi-server-network": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-server-network\" viewBox=\"0 0 24 24\"><path d=\"M13,19H14A1,1 0 0,1 15,20H22V22H15A1,1 0 0,1 14,23H10A1,1 0 0,1 9,22H2V20H9A1,1 0 0,1 10,19H11V17H4A1,1 0 0,1 3,16V12A1,1 0 0,1 4,11H20A1,1 0 0,1 21,12V16A1,1 0 0,1 20,17H13V19M4,3H20A1,1 0 0,1 21,4V8A1,1 0 0,1 20,9H4A1,1 0 0,1 3,8V4A1,1 0 0,1 4,3M9,7H10V5H9V7M9,15H10V13H9V15M5,5V7H7V5H5M5,13V15H7V13H5Z\"/></svg>",
    "mdi-television": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-television\" viewBox=\"0 0 24 24\"><path d=\"M21,17H3V5H21M21,3H3A2,2 0 0,0 1,5V17A2,2 0 0,0 3,19H8V21H16V19H21A2,2 0 0,0 23,17V5A2,2 0 0,0 21,3Z\"/></svg>",
    "mdi-projector": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-projector\" viewBox=\"0 0 24 24\"><path d=\"M16,6C14.87,6 13.77,6.35 12.84,7H4C2.89,7 2,7.89 2,9V15C2,16.11 2.89,17 4,17H5V18A1,1 0 0,0 6,19H8A1,1 0 0,0 9,18V17H15V18A1,1 0 0,0 16,19H18A1,1 0 0,0 19,18V17H20C21.11,17 22,16.11 22,15V9C22,7.89 21.11,7 20,7H19.15C18.23,6.35 17.13,6 16,6M16,7.5A3.5,3.5 0 0,1 19.5,11A3.5,3.5 0 0,1 16,14.5A3.5,3.5 0 0,1 12.5,11A3.5,3.5 0 0,1 16,7.5M4,9H8V10H4V9M16,9A2,2 0 0,0 14,11A2,2 0 0,0 16,13A2,2 0 0,0 18,11A2,2 0 0,0 16,9M4,11H8V12H4V11M4,13H8V14H4V13Z\"/></svg>",
    "mdi-exit-run": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-exit-run\" viewBox=\"0 0 24 24\"><path d=\"M13.34,8.17C12.41,8.17 11.65,7.4 11.65,6.47A1.69,1.69 0 0,1 13.34,4.78C14.28,4.78 15.04,5.54 15.04,6.47C15.04,7.4 14.28,8.17 13.34,8.17M10.3,19.93L4.37,18.75L4.71,17.05L8.86,17.9L10.21,11.04L8.69,11.64V14.5H7V10.54L11.4,8.67L12.07,8.59C12.67,8.59 13.17,8.93 13.5,9.44L14.36,10.79C15.04,12 16.39,12.82 18,12.82V14.5C16.14,14.5 14.44,13.67 13.34,12.4L12.84,14.94L14.61,16.63V23H12.92V17.9L11.14,16.21L10.3,19.93M21,23H19V3H6V16.11L4,15.69V1H21V23M6,23H4V19.78L6,20.2V23Z\"/></svg>"
  },
  "page": {
    "title": "Larkspur Logistics Network",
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
    "canvasHeight": 2500,
    "layerNames": {
      "layer1": "Physical",
      "layer2": "Routing",
      "layer3": "Security",
      "layer4": "Services"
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
    "panY": -280
  },
  "savedTopologyView": {
    "zoom": 0.9803921568627451,
    "panX": -40,
    "panY": -280
  },
  "tabViews": {
    "main": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -280
    },
    "tab-corporate-branch": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -380
    },
    "tab-corporate-dc": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -430
    },
    "tab-corporate-floor": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -280
    }
  },
  "documentTabs": [
    {
      "id": "main",
      "name": "HQ",
      "nodes": {
        "ispa": {
          "shape": "cloud",
          "name": "ISP A",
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
        "ispb": {
          "shape": "cloud",
          "name": "ISP B",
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
        "fw1": {
          "shape": "firewall",
          "name": "FW 1 Active",
          "ip": "10.20.0.2",
          "role": "Edge firewall",
          "tags": [
            "edge",
            "ha",
            {
              "type": "icon",
              "library": "mdi",
              "name": "shield-check"
            }
          ],
          "notes": [
            "<h3>Edge firewall cluster</h3><p>Active and passive pair. State sync over a dedicated 10G link, both WAN circuits on each node.</p><table><thead><tr><th>Circuit</th><th>Block</th><th>Speed</th></tr></thead><tbody><tr><td>ISP A fiber</td><td>203.0.113.0/29</td><td>1 Gbps</td></tr><tr><td>ISP B coax</td><td>198.51.100.0/29</td><td>500 Mbps</td></tr></tbody></table><ul><li>SD WAN hub for every branch</li><li>DMZ on VLAN 100</li><li>IPS on, TLS inspection for user VLANs only</li></ul>"
          ],
          "mac": "02:00:5E:20:00:02",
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
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fw2": {
          "shape": "firewall",
          "name": "FW 2 Passive",
          "ip": "10.20.0.3",
          "role": "Edge firewall",
          "tags": [
            "edge",
            "ha"
          ],
          "notes": [],
          "mac": "02:00:5E:20:00:03",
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
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "core1": {
          "shape": "switch",
          "name": "Core 1",
          "ip": "10.20.0.11",
          "role": "Core switch, stack member 1",
          "tags": [
            "core"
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
            "enabled": true,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "core2": {
          "shape": "switch",
          "name": "Core 2",
          "ip": "10.20.0.12",
          "role": "Core switch, stack member 2",
          "tags": [
            "core"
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
            "enabled": true,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "dmzsw": {
          "shape": "switch",
          "name": "DMZ Switch",
          "ip": "203.0.113.1",
          "role": "",
          "tags": [
            "dmz"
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
        "web": {
          "shape": "server",
          "name": "Web Server",
          "ip": "203.0.113.3",
          "role": "Customer portal",
          "tags": [
            "dmz",
            "web"
          ],
          "notes": [],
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
            "enabled": true,
            "protocol": "https",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "mail": {
          "shape": "server",
          "name": "Mail Relay",
          "ip": "203.0.113.4",
          "role": "SMTP relay",
          "tags": [
            "dmz",
            "mail"
          ],
          "notes": [],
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
        "rproxy": {
          "shape": "load-balancer",
          "name": "Reverse Proxy",
          "ip": "203.0.113.5",
          "role": "TLS offload",
          "tags": [
            "dmz"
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
        "vpn": {
          "shape": "vpn",
          "name": "Remote Access",
          "ip": "203.0.113.6",
          "role": "Client VPN",
          "tags": [
            "dmz",
            "vpn"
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
        "hv1": {
          "shape": "server",
          "name": "HV 01",
          "ip": "10.20.20.11",
          "role": "Hypervisor",
          "tags": [
            "cluster"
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
            "protocol": "https",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "hv2": {
          "shape": "server",
          "name": "HV 02",
          "ip": "10.20.20.12",
          "role": "Hypervisor",
          "tags": [
            "cluster"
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
            "protocol": "https",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "hv3": {
          "shape": "server",
          "name": "HV 03",
          "ip": "10.20.20.13",
          "role": "Hypervisor",
          "tags": [
            "cluster"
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
            "protocol": "https",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "dc01": {
          "shape": "vm",
          "name": "DC01",
          "ip": "10.20.20.21",
          "role": "Domain controller, DNS",
          "tags": [
            "identity"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "hv1",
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
        "fs01": {
          "shape": "vm",
          "name": "FS01",
          "ip": "10.20.20.22",
          "role": "File server",
          "tags": [
            "files"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "hv2",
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
        "erp01": {
          "shape": "vm",
          "name": "ERP01",
          "ip": "10.20.20.23",
          "role": "ERP application",
          "tags": [
            "erp"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "hv3",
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
        "srvsw": {
          "shape": "switch",
          "name": "Server Switch",
          "ip": "10.20.0.21",
          "role": "25G leaf",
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
        "san": {
          "shape": "database",
          "name": "SAN",
          "ip": "10.20.21.10",
          "role": "iSCSI, 120 TB",
          "tags": [
            "storage"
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
        "bkp": {
          "shape": "nas",
          "name": "Backup Appliance",
          "ip": "10.20.21.20",
          "role": "Immutable backups",
          "tags": [
            "backup"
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
        "dist1": {
          "shape": "switch",
          "name": "Dist Floor 1",
          "ip": "10.20.0.31",
          "role": "",
          "tags": [],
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
        "dist2": {
          "shape": "switch",
          "name": "Dist Floor 2",
          "ip": "10.20.0.32",
          "role": "",
          "tags": [],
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
        "wlc": {
          "shape": "router",
          "name": "Wi Fi Controller",
          "ip": "10.20.10.5",
          "role": "Manages 18 APs",
          "tags": [
            "wifi"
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
        "pbx": {
          "shape": "server",
          "name": "Call Manager",
          "ip": "10.20.40.5",
          "role": "SIP and voicemail",
          "tags": [
            "voice"
          ],
          "notes": [],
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
        "sip": {
          "shape": "cloud",
          "name": "SIP Trunk",
          "ip": "",
          "role": "30 channels",
          "tags": [
            "voice"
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
        "acc1a": {
          "shape": "switch",
          "name": "Access 1A",
          "ip": "10.20.0.41",
          "role": "48 port PoE",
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
        "acc1b": {
          "shape": "switch",
          "name": "Access 1B",
          "ip": "10.20.0.42",
          "role": "48 port PoE",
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
        "acc2a": {
          "shape": "switch",
          "name": "Access 2A",
          "ip": "10.20.0.43",
          "role": "48 port PoE",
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
        "acc2b": {
          "shape": "switch",
          "name": "Access 2B",
          "ip": "10.20.0.44",
          "role": "48 port PoE",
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
        "pcs": {
          "shape": "pc",
          "name": "Desktops",
          "ip": "VLAN 30",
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
        "phones": {
          "shape": "phone",
          "name": "IP Phones",
          "ip": "VLAN 40",
          "role": "",
          "tags": [
            "voice"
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
        "printer": {
          "shape": "printer",
          "name": "Printers",
          "ip": "VLAN 50",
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
        "laptops": {
          "shape": "laptop",
          "name": "Docked Laptops",
          "ip": "VLAN 30",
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
        "ap1": {
          "shape": "access-point",
          "name": "AP Floor 1",
          "ip": "10.20.10.21",
          "role": "",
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
        "ap2": {
          "shape": "access-point",
          "name": "AP Floor 2",
          "ip": "10.20.10.22",
          "role": "",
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
        "ap3": {
          "shape": "access-point",
          "name": "AP Lobby",
          "ip": "10.20.10.23",
          "role": "",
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
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-hq-19",
            "from": "ispa",
            "to": "fw1",
            "width": 5.8,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "1 Gbps fiber",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-20",
            "from": "ispb",
            "to": "fw2",
            "width": 5.8,
            "color": "#eab308",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "500 Mbps coax",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-21",
            "from": "fw1",
            "to": "fw2",
            "width": 4.7,
            "color": "#f43f5e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "ha0",
            "toPort": "ha0",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "HA sync",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-22",
            "from": "fw1",
            "to": "core1",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-23",
            "from": "fw2",
            "to": "core2",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-24",
            "from": "core1",
            "to": "core2",
            "width": 8.2,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "40G stack",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-25",
            "from": "fw2",
            "to": "dmzsw",
            "width": 4.7,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "port5",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "VLAN 100",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-26",
            "from": "dmzsw",
            "to": "web",
            "width": 4.7,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-27",
            "from": "dmzsw",
            "to": "mail",
            "width": 4.7,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-28",
            "from": "dmzsw",
            "to": "rproxy",
            "width": 4.7,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-29",
            "from": "dmzsw",
            "to": "vpn",
            "width": 4.7,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-30",
            "from": "core1",
            "to": "srvsw",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "2 x 25G",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-31",
            "from": "srvsw",
            "to": "hv1",
            "width": 4.7,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-32",
            "from": "srvsw",
            "to": "hv2",
            "width": 4.7,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-33",
            "from": "srvsw",
            "to": "hv3",
            "width": 4.7,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-34",
            "from": "srvsw",
            "to": "san",
            "width": 5.8,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "iSCSI",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-35",
            "from": "srvsw",
            "to": "bkp",
            "width": 5.8,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Backup",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-36",
            "from": "core1",
            "to": "dist1",
            "width": 4.7,
            "color": "#06b6d4",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-37",
            "from": "core2",
            "to": "dist2",
            "width": 4.7,
            "color": "#06b6d4",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-38",
            "from": "core1",
            "to": "dist2",
            "width": 4.7,
            "color": "#06b6d4",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-39",
            "from": "core2",
            "to": "dist1",
            "width": 4.7,
            "color": "#06b6d4",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-40",
            "from": "core2",
            "to": "wlc",
            "width": 4.7,
            "color": "#8b5cf6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "VLAN 10",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-41",
            "from": "core2",
            "to": "pbx",
            "width": 4.7,
            "color": "#ec4899",
            "direction": "none",
            "type": "main",
            "notes": [
              "Voice VLAN 40"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-42",
            "from": "pbx",
            "to": "sip",
            "width": 4.7,
            "color": "#ec4899",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "SIP over TLS",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-43",
            "from": "dist1",
            "to": "acc1a",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-44",
            "from": "dist1",
            "to": "acc1b",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-45",
            "from": "dist2",
            "to": "acc2a",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-46",
            "from": "dist2",
            "to": "acc2b",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-47",
            "from": "acc1a",
            "to": "pcs",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-48",
            "from": "acc1b",
            "to": "phones",
            "width": 4.7,
            "color": "#ec4899",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-49",
            "from": "acc2a",
            "to": "printer",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-50",
            "from": "acc2b",
            "to": "laptops",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-51",
            "from": "acc2b",
            "to": "ap1",
            "width": 4.7,
            "color": "#8b5cf6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "g1/0/47",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "PoE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-52",
            "from": "wlc",
            "to": "ap2",
            "width": 4.7,
            "color": "#8b5cf6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "label": "CAPWAP",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-hq-53",
            "from": "wlc",
            "to": "ap3",
            "width": 4.7,
            "color": "#8b5cf6",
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
            "id": "edge-hq-54",
            "from": "wlc",
            "to": "ap1",
            "width": 4.7,
            "color": "#8b5cf6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "ispa": {
          "x": 1320,
          "y": 315
        },
        "ispb": {
          "x": 2136,
          "y": 315
        },
        "fw1": {
          "x": 1320,
          "y": 673
        },
        "fw2": {
          "x": 2136,
          "y": 673
        },
        "core1": {
          "x": 1320,
          "y": 1030
        },
        "core2": {
          "x": 2136,
          "y": 1030
        },
        "dmzsw": {
          "x": 3388,
          "y": 783
        },
        "web": {
          "x": 3007,
          "y": 645
        },
        "mail": {
          "x": 3741,
          "y": 645
        },
        "rproxy": {
          "x": 3007,
          "y": 920
        },
        "vpn": {
          "x": 3741,
          "y": 920
        },
        "hv1": {
          "x": 340,
          "y": 1003
        },
        "hv2": {
          "x": 667,
          "y": 1003
        },
        "hv3": {
          "x": 993,
          "y": 1003
        },
        "dc01": {
          "x": 340,
          "y": 686
        },
        "fs01": {
          "x": 667,
          "y": 686
        },
        "erp01": {
          "x": 993,
          "y": 686
        },
        "srvsw": {
          "x": 667,
          "y": 1333
        },
        "san": {
          "x": 340,
          "y": 1333
        },
        "bkp": {
          "x": 993,
          "y": 1333
        },
        "dist1": {
          "x": 1524,
          "y": 1388
        },
        "dist2": {
          "x": 1932,
          "y": 1388
        },
        "wlc": {
          "x": 2816,
          "y": 1443
        },
        "pbx": {
          "x": 3224,
          "y": 1443
        },
        "sip": {
          "x": 3632,
          "y": 1443
        },
        "acc1a": {
          "x": 1320,
          "y": 2006
        },
        "acc1b": {
          "x": 1646,
          "y": 2006
        },
        "acc2a": {
          "x": 1973,
          "y": 2006
        },
        "acc2b": {
          "x": 2299,
          "y": 2006
        },
        "pcs": {
          "x": 1320,
          "y": 2226
        },
        "phones": {
          "x": 1646,
          "y": 2226
        },
        "printer": {
          "x": 1973,
          "y": 2226
        },
        "laptops": {
          "x": 2299,
          "y": 2226
        },
        "ap1": {
          "x": 2816,
          "y": 2075
        },
        "ap2": {
          "x": 3197,
          "y": 2075
        },
        "ap3": {
          "x": 3578,
          "y": 2075
        }
      },
      "sizes": {
        "ispa": 82,
        "ispb": 82,
        "fw1": 73,
        "fw2": 73,
        "core1": 73,
        "core2": 73,
        "dmzsw": 63,
        "web": 60,
        "mail": 60,
        "rproxy": 60,
        "vpn": 60,
        "hv1": 63,
        "hv2": 63,
        "hv3": 63,
        "dc01": 52,
        "fs01": 52,
        "erp01": 52,
        "srvsw": 63,
        "san": 60,
        "bkp": 60,
        "dist1": 63,
        "dist2": 63,
        "wlc": 60,
        "pbx": 60,
        "sip": 63,
        "acc1a": 57,
        "acc1b": 57,
        "acc2a": 57,
        "acc2b": 57,
        "pcs": 46,
        "phones": 44,
        "printer": 46,
        "laptops": 46,
        "ap1": 54,
        "ap2": 54,
        "ap3": 54
      },
      "styles": {
        "ispa": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "ispb": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "fw1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "wall-fire"
            }
          }
        },
        "fw2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "wall-fire"
            }
          }
        },
        "core1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "core2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "dmzsw": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "web": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "web"
            }
          }
        },
        "mail": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "email-fast"
            }
          }
        },
        "rproxy": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "nginx"
            }
          }
        },
        "vpn": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "vpn"
            }
          }
        },
        "hv1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "hv2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "hv3": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "dc01": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "account-key"
            }
          }
        },
        "fs01": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "folder-network"
            }
          }
        },
        "erp01": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "application-cog"
            }
          }
        },
        "srvsw": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "san": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "database"
            }
          }
        },
        "bkp": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "backup-restore"
            }
          }
        },
        "dist1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "dist2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "wlc": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "router-wireless"
            }
          }
        },
        "pbx": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "phone-voip"
            }
          }
        },
        "sip": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "phone-classic"
            }
          }
        },
        "acc1a": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "acc1b": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "acc2a": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "acc2b": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "pcs": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "desktop-classic"
            }
          }
        },
        "phones": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "deskphone"
            }
          }
        },
        "printer": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "printer"
            }
          }
        },
        "laptops": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "laptop"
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
        "ap3": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        }
      },
      "legend": {
        "#22c55e": "ISP A fiber",
        "#eab308": "ISP B coax",
        "#f43f5e": "HA and state sync",
        "#3b82f6": "40G and 10G core",
        "#06b6d4": "10G distribution",
        "#14b8a6": "1G and PoE access",
        "#ef4444": "DMZ",
        "#f97316": "Storage network",
        "#8b5cf6": "Wireless",
        "#ec4899": "Voice VLAN 40"
      },
      "rects": {
        "list": [
          {
            "id": "rect-hq-4",
            "x": 150,
            "y": 466,
            "width": 1034,
            "height": 1045,
            "color": "#3b82f6",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-hq-7",
            "x": 2599,
            "y": 439,
            "width": 1251,
            "height": 605,
            "color": "#ef4444",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-hq-10",
            "x": 2599,
            "y": 1140,
            "width": 1251,
            "height": 523,
            "color": "#ec4899",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-hq-13",
            "x": 1157,
            "y": 1773,
            "width": 1306,
            "height": 577,
            "color": "#14b8a6",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-hq-16",
            "x": 2599,
            "y": 1773,
            "width": 1251,
            "height": 577,
            "color": "#8b5cf6",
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
            "id": "text-hq-1",
            "x": 177,
            "y": 260,
            "content": "Larkspur Logistics HQ",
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
            "id": "text-hq-2",
            "x": 177,
            "y": 329,
            "content": "Internet edge, DMZ, core, server room, Wi Fi and voice",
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
            "id": "text-hq-5",
            "x": 183,
            "y": 530,
            "content": "Server Room",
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
            "id": "text-hq-6",
            "x": 183,
            "y": 582,
            "content": "VLAN 20  10.20.20.0/24",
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
            "id": "text-hq-8",
            "x": 2631,
            "y": 502,
            "content": "DMZ  VLAN 100",
            "fontSize": 41,
            "color": "#ef4444",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-hq-9",
            "x": 2631,
            "y": 554,
            "content": "203.0.113.0/29 published services",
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
            "id": "text-hq-11",
            "x": 2631,
            "y": 1203,
            "content": "Wi Fi and Voice",
            "fontSize": 41,
            "color": "#ec4899",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-hq-12",
            "x": 2631,
            "y": 1256,
            "content": "Controllers and call control",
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
            "id": "text-hq-14",
            "x": 1189,
            "y": 1836,
            "content": "Floors 1 and 2",
            "fontSize": 41,
            "color": "#14b8a6",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-hq-15",
            "x": 1189,
            "y": 1888,
            "content": "User VLAN 30, voice VLAN 40, print VLAN 50",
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
            "id": "text-hq-17",
            "x": 2631,
            "y": 1836,
            "content": "Access Points",
            "fontSize": 41,
            "color": "#8b5cf6",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-hq-18",
            "x": 2631,
            "y": 1888,
            "content": "Corporate, guest and IoT SSIDs",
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
            "id": "text-hq-55",
            "x": 544,
            "y": 1704,
            "content": "Site summary",
            "fontSize": 33,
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
            "id": "text-hq-56",
            "x": 544,
            "y": 1759,
            "content": "VLAN 10  Management\nVLAN 20  Servers\nVLAN 30  Users\nVLAN 40  Voice\nVLAN 50  Printers\nVLAN 100  DMZ\n\n220 staff, 2 floors, 18 APs",
            "fontSize": 24,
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
            "id": "img-hq-3",
            "name": "Company badge",
            "x": 3210.5,
            "y": 151.5,
            "width": 639,
            "height": 229,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMjAwIiB2aWV3Qm94PSIwIDAgNTYwIDIwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIxOTYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMDAiIGN5PSIxMDAiIHI9IjY0IiBmaWxsPSIjZjU5ZTBiIiBvcGFjaXR5PSIwLjE4IiBzdHJva2U9IiNmNTllMGIiIHN0cm9rZS13aWR0aD0iNiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTI0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iNjgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmNTllMGIiIHRleHQtYW5jaG9yPSJtaWRkbGUiPkw8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSI5NiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjQwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5Ij5MYXJrc3B1ciBMb2dpc3RpY3M8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSIxNDIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyNCIgZmlsbD0iIzk0YTNiOCI+SFEgbmV0d29yaywgMjIwIHN0YWZmPC90ZXh0Pjwvc3ZnPg==",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [],
            "baseWidth": 639,
            "baseHeight": 229
          }
        ]
      },
      "pageState": {
        "title": "Larkspur Logistics Network",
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
        "canvasHeight": 2500,
        "layerNames": {
          "layer1": "Physical",
          "layer2": "Routing",
          "layer3": "Security",
          "layer4": "Services"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "network",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "grid"
      },
      "k": 1.3602941176470589
    },
    {
      "id": "tab-corporate-branch",
      "name": "Branch Office",
      "nodes": {
        "b-hqfw": {
          "shape": "firewall",
          "name": "HQ Firewall Pair",
          "ip": "203.0.113.2",
          "role": "SD WAN hub",
          "tags": [
            "hub"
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
        "b-hqcore": {
          "shape": "switch",
          "name": "HQ Core",
          "ip": "10.20.0.11",
          "role": "",
          "tags": [],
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
        "b-inet": {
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
        "b-lte": {
          "shape": "cloud",
          "name": "LTE Carrier",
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
        "b-edge": {
          "shape": "router",
          "name": "SD WAN Edge",
          "ip": "10.30.0.1",
          "role": "Branch router",
          "tags": [
            "sdwan",
            {
              "type": "icon",
              "library": "mdi",
              "name": "sim"
            },
            {
              "type": "icon",
              "library": "mdi",
              "name": "shield-lock"
            }
          ],
          "notes": [
            "<h3>Path policy</h3><table><thead><tr><th>Traffic</th><th>Preferred</th><th>Fallback</th></tr></thead><tbody><tr><td>Voice</td><td>Tunnel 1</td><td>Tunnel 2</td></tr><tr><td>ERP</td><td>Tunnel 1</td><td>Tunnel 2</td></tr><tr><td>Web</td><td>Local breakout</td><td>Tunnel 1</td></tr><tr><td>Updates</td><td>Local breakout</td><td>Paused on LTE</td></tr></tbody></table><pre><code>tunnel 1: ipsec, bfd 300ms, mtu 1400\ntunnel 2: ipsec over lte, bfd 1s</code></pre>"
          ],
          "mac": "02:00:5E:30:00:01",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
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
        "b-sw": {
          "shape": "switch",
          "name": "Branch Switch",
          "ip": "10.30.0.2",
          "role": "24 port PoE",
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
        "b-ap": {
          "shape": "access-point",
          "name": "Branch AP",
          "ip": "10.30.0.21",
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
        "b-pc": {
          "shape": "pc",
          "name": "Workstations",
          "ip": "10.30.1.0/24",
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
        "b-phone": {
          "shape": "phone",
          "name": "IP Phones",
          "ip": "10.30.2.0/24",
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
        "b-prn": {
          "shape": "printer",
          "name": "Printer",
          "ip": "10.30.0.50",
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
        "b-nvr": {
          "shape": "camera",
          "name": "Camera NVR",
          "ip": "10.30.3.10",
          "role": "",
          "tags": [],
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
        "b-cache": {
          "shape": "server",
          "name": "Update Cache",
          "ip": "10.30.0.40",
          "role": "Local software cache",
          "tags": [],
          "notes": [],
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
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-branch-9",
            "from": "b-hqfw",
            "to": "b-inet",
            "width": 5.8,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "1 Gbps",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-10",
            "from": "b-edge",
            "to": "b-inet",
            "width": 5.8,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "wan1",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "500 Mbps fiber",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-11",
            "from": "b-edge",
            "to": "b-lte",
            "width": 4.7,
            "color": "#f59e0b",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "wan2",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "LTE backup",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-12",
            "from": "b-hqfw",
            "to": "b-hqcore",
            "width": 5.8,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-13",
            "from": "b-hqfw",
            "to": "b-edge",
            "width": 5.8,
            "color": "#a855f7",
            "direction": "both",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Tunnel 1  primary over fiber",
            "animate": true,
            "animationStyle": "dots",
            "animationSpeed": 1.5,
            "waypoints": [
              {
                "x": 1164,
                "y": 813
              },
              {
                "x": 2671,
                "y": 813
              }
            ],
            "_pairIndex": 0,
            "_pairTotal": 2
          },
          {
            "id": "edge-branch-14",
            "from": "b-hqfw",
            "to": "b-edge",
            "width": 4.7,
            "color": "#f43f5e",
            "direction": "both",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Tunnel 2  backup over LTE",
            "waypoints": [
              {
                "x": 1164,
                "y": 1086
              },
              {
                "x": 2671,
                "y": 1086
              }
            ],
            "_pairIndex": 1,
            "_pairTotal": 2
          },
          {
            "id": "edge-branch-15",
            "from": "b-edge",
            "to": "b-sw",
            "width": 5.8,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "1G trunk",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-16",
            "from": "b-sw",
            "to": "b-ap",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-17",
            "from": "b-sw",
            "to": "b-pc",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-18",
            "from": "b-sw",
            "to": "b-phone",
            "width": 4.7,
            "color": "#ec4899",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-19",
            "from": "b-sw",
            "to": "b-prn",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-20",
            "from": "b-sw",
            "to": "b-nvr",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-branch-21",
            "from": "b-sw",
            "to": "b-cache",
            "width": 4.7,
            "color": "#14b8a6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "b-hqfw": {
          "x": 643,
          "y": 949
        },
        "b-hqcore": {
          "x": 643,
          "y": 1386
        },
        "b-inet": {
          "x": 1904,
          "y": 486
        },
        "b-lte": {
          "x": 1904,
          "y": 1386
        },
        "b-edge": {
          "x": 3083,
          "y": 949
        },
        "b-sw": {
          "x": 3192,
          "y": 1413
        },
        "b-ap": {
          "x": 2644,
          "y": 1823
        },
        "b-pc": {
          "x": 2863,
          "y": 1823
        },
        "b-phone": {
          "x": 3083,
          "y": 1823
        },
        "b-prn": {
          "x": 3302,
          "y": 1823
        },
        "b-nvr": {
          "x": 3521,
          "y": 1823
        },
        "b-cache": {
          "x": 3740,
          "y": 1823
        }
      },
      "sizes": {
        "b-hqfw": 76,
        "b-hqcore": 68,
        "b-inet": 90,
        "b-lte": 82,
        "b-edge": 74,
        "b-sw": 63,
        "b-ap": 49,
        "b-pc": 46,
        "b-phone": 44,
        "b-prn": 46,
        "b-nvr": 46,
        "b-cache": 46
      },
      "styles": {
        "b-hqfw": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "wall-fire"
            }
          }
        },
        "b-hqcore": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "b-inet": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "b-lte": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "signal-cellular-3"
            }
          }
        },
        "b-edge": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "router-network"
            }
          }
        },
        "b-sw": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "b-ap": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "b-pc": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "desktop-classic"
            }
          }
        },
        "b-phone": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "deskphone"
            }
          }
        },
        "b-prn": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "printer"
            }
          }
        },
        "b-nvr": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "b-cache": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cached"
            }
          }
        }
      },
      "legend": {
        "#22c55e": "Fiber internet",
        "#f59e0b": "LTE backup",
        "#a855f7": "Primary tunnel",
        "#f43f5e": "Backup tunnel",
        "#14b8a6": "Branch LAN",
        "#3b82f6": "HQ core",
        "#ec4899": "Voice"
      },
      "rects": {
        "list": [
          {
            "id": "rect-branch-3",
            "x": 150,
            "y": 486,
            "width": 987,
            "height": 1227,
            "color": "#3b82f6",
            "style": "filled",
            "lineStyle": "dashed",
            "fillOpacity": 0.12,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-branch-6",
            "x": 2534,
            "y": 1168,
            "width": 1316,
            "height": 982,
            "color": "#14b8a6",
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
            "id": "text-branch-1",
            "x": 150,
            "y": 213,
            "content": "Riverside Branch",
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
            "id": "text-branch-2",
            "x": 150,
            "y": 281,
            "content": "SD WAN edge with two tunnels back to HQ",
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
            "id": "text-branch-4",
            "x": 183,
            "y": 548,
            "content": "HQ",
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
            "id": "text-branch-5",
            "x": 183,
            "y": 600,
            "content": "Hub for every branch",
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
            "id": "text-branch-7",
            "x": 2567,
            "y": 1230,
            "content": "Branch LAN",
            "fontSize": 41,
            "color": "#14b8a6",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-branch-8",
            "x": 2567,
            "y": 1282,
            "content": "10.30.0.0/22, 24 staff",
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
            "id": "text-branch-22",
            "x": 1246,
            "y": 1850,
            "content": "Voice and ERP always ride a tunnel.\nWeb traffic breaks out locally.\nIf fiber fails, both tunnels move to LTE\nand software updates pause.",
            "fontSize": 25,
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
        "list": []
      },
      "pageState": {
        "title": "Larkspur Logistics Network",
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
          "layer2": "Routing",
          "layer3": "Security",
          "layer4": "Services"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "network",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "grid"
      },
      "k": 1.364256480218281
    },
    {
      "id": "tab-corporate-dc",
      "name": "Data Center",
      "nodes": {
        "rackA1": {
          "shape": "server",
          "name": "Rack A1 42U",
          "ip": "",
          "role": "rack",
          "tags": [
            "rack"
          ],
          "notes": [
            "Compute rack. 2 x 32A feeds, A and B PDUs on the side rails."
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
          "rackCapacity": "42",
          "rackFaceView": "split"
        },
        "rackA2": {
          "shape": "server",
          "name": "Rack A2 48U",
          "ip": "",
          "role": "rack",
          "tags": [
            "rack"
          ],
          "notes": [
            "Storage, network core and Kubernetes. Taller 48U rack."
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
          "rackCapacity": "48",
          "rackFaceView": "split"
        },
        "a1-pp": {
          "shape": "patch-panel",
          "name": "Copper Patch A1",
          "ip": "48 port Cat6A",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "42",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-fpp": {
          "shape": "patch-panel",
          "name": "Fiber Patch A1",
          "ip": "24 LC duplex",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "42",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-cm1": {
          "shape": "cable-management",
          "name": "Cable Manager",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "41",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-tor1": {
          "shape": "switch",
          "name": "Leaf A1 1",
          "ip": "10.40.0.11",
          "role": "48 x 25G, 8 x 100G",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "40",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "rackA1",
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
        "a1-tor2": {
          "shape": "switch",
          "name": "Leaf A1 2",
          "ip": "10.40.0.12",
          "role": "48 x 25G, 8 x 100G",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "39",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "rackA1",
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
        "a1-cm2": {
          "shape": "cable-management",
          "name": "Cable Manager",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "38",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-mgmt": {
          "shape": "switch",
          "name": "Mgmt Switch A1",
          "ip": "10.40.255.11",
          "role": "1G out of band",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "37",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-edge": {
          "shape": "router",
          "name": "Edge Router 1",
          "ip": "203.0.113.17",
          "role": "BGP to Carrier A",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "35",
          "uHeight": "2",
          "layer": "layer2",
          "assignedRack": "rackA1",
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
        "a1-blank1": {
          "shape": "blank-panel",
          "name": "Blank 2U",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "33",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-esx01": {
          "shape": "server",
          "name": "ESX 01",
          "ip": "10.40.10.11",
          "role": "2U, 1 TB RAM",
          "tags": [
            "compute"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "31",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-esx02": {
          "shape": "server",
          "name": "ESX 02",
          "ip": "10.40.10.12",
          "role": "2U, 1 TB RAM",
          "tags": [
            "compute"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "29",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-esx03": {
          "shape": "server",
          "name": "ESX 03",
          "ip": "10.40.10.13",
          "role": "2U, 1 TB RAM",
          "tags": [
            "compute"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "27",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-esx04": {
          "shape": "server",
          "name": "ESX 04",
          "ip": "10.40.10.14",
          "role": "2U, 1 TB RAM",
          "tags": [
            "compute"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "25",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-db01": {
          "shape": "database",
          "name": "DB 01",
          "ip": "10.40.11.11",
          "role": "Primary database",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "23",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-db02": {
          "shape": "database",
          "name": "DB 02",
          "ip": "10.40.11.12",
          "role": "Replica",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "21",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-kvm": {
          "shape": "kvm",
          "name": "KVM Console",
          "ip": "10.40.255.20",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "20",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-blank2": {
          "shape": "blank-panel",
          "name": "Blank 3U",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "17",
          "uHeight": "3",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-bkp": {
          "shape": "server",
          "name": "Backup Server",
          "ip": "10.40.12.10",
          "role": "4U, 400 TB",
          "tags": [
            "backup"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "13",
          "uHeight": "4",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-tape": {
          "shape": "nas",
          "name": "Tape Library",
          "ip": "10.40.12.20",
          "role": "LTO 9, 40 slots",
          "tags": [
            "backup"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "9",
          "uHeight": "4",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-spare": {
          "shape": "blank-panel",
          "name": "Reserved 6U",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [
            "Reserved for two more ESX hosts in Q2."
          ],
          "mac": "",
          "rackUnit": "3",
          "uHeight": "6",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-ats": {
          "shape": "pdu",
          "name": "Transfer Switch",
          "ip": "",
          "role": "ATS, A and B feed",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "1",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a1-pdua": {
          "shape": "pdu",
          "name": "PDU A",
          "ip": "",
          "role": "0U, 32A feed A",
          "tags": [
            "power"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
          "rackMount": "left"
        },
        "a1-pdub": {
          "shape": "pdu",
          "name": "PDU B",
          "ip": "",
          "role": "0U, 32A feed B",
          "tags": [
            "power"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA1",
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
        "a2-pp": {
          "shape": "patch-panel",
          "name": "Copper Patch A2",
          "ip": "48 port Cat6A",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "48",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-fpp": {
          "shape": "patch-panel",
          "name": "Fiber Patch A2",
          "ip": "24 LC duplex",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "48",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-cm1": {
          "shape": "cable-management",
          "name": "Cable Manager",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "47",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-spine1": {
          "shape": "switch",
          "name": "Spine 1",
          "ip": "10.40.0.1",
          "role": "32 x 100G",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "46",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "rackA2",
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
        "a2-spine2": {
          "shape": "switch",
          "name": "Spine 2",
          "ip": "10.40.0.2",
          "role": "32 x 100G",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "45",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "rackA2",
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
        "a2-edge": {
          "shape": "router",
          "name": "Edge Router 2",
          "ip": "198.51.100.17",
          "role": "BGP to Carrier B",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "43",
          "uHeight": "2",
          "layer": "layer2",
          "assignedRack": "rackA2",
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
        "a2-fw": {
          "shape": "firewall",
          "name": "DC Firewall",
          "ip": "10.40.0.5",
          "role": "East west inspection",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "41",
          "uHeight": "2",
          "layer": "layer3",
          "assignedRack": "rackA2",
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
        "a2-ctrl": {
          "shape": "database",
          "name": "Storage Controller",
          "ip": "10.40.20.10",
          "role": "Dual controller, NVMe",
          "tags": [
            "storage"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "37",
          "uHeight": "4",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-shelf1": {
          "shape": "nas",
          "name": "Disk Shelf 1",
          "ip": "",
          "role": "24 x 15 TB",
          "tags": [
            "storage"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "35",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-shelf2": {
          "shape": "nas",
          "name": "Disk Shelf 2",
          "ip": "",
          "role": "24 x 15 TB",
          "tags": [
            "storage"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "33",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-k8s1": {
          "shape": "server",
          "name": "K8s Node 1",
          "ip": "10.40.30.11",
          "role": "1U",
          "tags": [
            "kubernetes"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "32",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-k8s2": {
          "shape": "server",
          "name": "K8s Node 2",
          "ip": "10.40.30.12",
          "role": "1U",
          "tags": [
            "kubernetes"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "31",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-k8s3": {
          "shape": "server",
          "name": "K8s Node 3",
          "ip": "10.40.30.13",
          "role": "1U",
          "tags": [
            "kubernetes"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "30",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-k8s4": {
          "shape": "server",
          "name": "K8s Node 4",
          "ip": "10.40.30.14",
          "role": "1U",
          "tags": [
            "kubernetes"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "29",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-k8s5": {
          "shape": "server",
          "name": "K8s Node 5",
          "ip": "10.40.30.15",
          "role": "1U",
          "tags": [
            "kubernetes"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "28",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-k8s6": {
          "shape": "server",
          "name": "K8s Node 6",
          "ip": "10.40.30.16",
          "role": "1U",
          "tags": [
            "kubernetes"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "27",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-gpu": {
          "shape": "server",
          "name": "GPU Server",
          "ip": "10.40.31.10",
          "role": "4U, 8 GPUs",
          "tags": [
            "ml"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "22",
          "uHeight": "4",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-blank": {
          "shape": "blank-panel",
          "name": "Blank 2U",
          "ip": "",
          "role": "",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "20",
          "uHeight": "2",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-console": {
          "shape": "server",
          "name": "Console Server",
          "ip": "10.40.255.2",
          "role": "48 serial ports",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "4",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-mgmt": {
          "shape": "switch",
          "name": "Mgmt Switch A2",
          "ip": "10.40.255.12",
          "role": "1G out of band",
          "tags": [],
          "notes": [],
          "mac": "",
          "rackUnit": "4",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "a2-pdua": {
          "shape": "pdu",
          "name": "PDU A",
          "ip": "",
          "role": "0U, 32A feed A",
          "tags": [
            "power"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
          "rackMount": "left"
        },
        "a2-pdub": {
          "shape": "pdu",
          "name": "PDU B",
          "ip": "",
          "role": "0U, 32A feed B",
          "tags": [
            "power"
          ],
          "notes": [],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer1",
          "assignedRack": "rackA2",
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
        "carA": {
          "shape": "cloud",
          "name": "Carrier A",
          "ip": "AS64500",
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
        "carB": {
          "shape": "cloud",
          "name": "Carrier B",
          "ip": "AS64501",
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
        "hqfiber": {
          "shape": "gateway",
          "name": "HQ Dark Fiber",
          "ip": "2 x 100G DWDM",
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
        "offsite": {
          "shape": "bucket",
          "name": "Vault Site",
          "ip": "Tape rotation, weekly",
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
        "oob": {
          "shape": "router",
          "name": "OOB LTE Router",
          "ip": "10.40.255.1",
          "role": "Out of band access",
          "tags": [],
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
        "noc": {
          "shape": "monitor",
          "name": "NOC Screens",
          "ip": "10.40.255.50",
          "role": "",
          "tags": [],
          "notes": [],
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
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-dc-4",
            "from": "carA",
            "to": "a1-edge",
            "width": 6.1,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "xe0",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G cross connect",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-5",
            "from": "carB",
            "to": "a2-edge",
            "width": 6.1,
            "color": "#eab308",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "xe0",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "10G cross connect",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-6",
            "from": "hqfiber",
            "to": "a2-fpp",
            "width": 7.3,
            "color": "#a855f7",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "100G to HQ",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-7",
            "from": "a1-edge",
            "to": "a2-spine1",
            "width": 6.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "100G, et1 to Eth1"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-8",
            "from": "a2-edge",
            "to": "a2-spine2",
            "width": 6.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-9",
            "from": "a2-fpp",
            "to": "a2-spine1",
            "width": 4.9,
            "color": "#a855f7",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-10",
            "from": "a1-tor1",
            "to": "a2-spine1",
            "width": 7.3,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "Eth49 to Eth2"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "4 x 100G uplinks",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-11",
            "from": "a1-tor2",
            "to": "a2-spine2",
            "width": 6.1,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [
              "Eth49 to Eth2"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-12",
            "from": "a1-tor1",
            "to": "a1-esx01",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-13",
            "from": "a1-tor1",
            "to": "a1-esx02",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-14",
            "from": "a1-tor1",
            "to": "a1-esx03",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-15",
            "from": "a1-tor1",
            "to": "a1-esx04",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-16",
            "from": "a1-tor1",
            "to": "a1-db01",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-17",
            "from": "a1-tor1",
            "to": "a1-db02",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-18",
            "from": "a1-tor2",
            "to": "a1-bkp",
            "width": 4.9,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-19",
            "from": "a1-bkp",
            "to": "a1-tape",
            "width": 4.9,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [
              "SAS"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-20",
            "from": "a2-spine1",
            "to": "a2-fw",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-21",
            "from": "a2-spine1",
            "to": "a2-ctrl",
            "width": 4.9,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-22",
            "from": "a2-ctrl",
            "to": "a2-shelf1",
            "width": 4.9,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-23",
            "from": "a2-ctrl",
            "to": "a2-shelf2",
            "width": 4.9,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-24",
            "from": "a2-spine2",
            "to": "a2-k8s1",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-25",
            "from": "a2-spine2",
            "to": "a2-k8s2",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-26",
            "from": "a2-spine2",
            "to": "a2-k8s3",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-27",
            "from": "a2-spine2",
            "to": "a2-k8s4",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-28",
            "from": "a2-spine2",
            "to": "a2-k8s5",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-29",
            "from": "a2-spine2",
            "to": "a2-k8s6",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-30",
            "from": "a2-spine2",
            "to": "a2-gpu",
            "width": 4.9,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-31",
            "from": "a1-tape",
            "to": "offsite",
            "width": 4.9,
            "color": "#f59e0b",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Courier, weekly",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-32",
            "from": "a2-console",
            "to": "oob",
            "width": 4.9,
            "color": "#94a3b8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Serial and LTE",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-33",
            "from": "a1-mgmt",
            "to": "a2-mgmt",
            "width": 4.9,
            "color": "#94a3b8",
            "direction": "none",
            "type": "main",
            "notes": [
              "Out of band ring"
            ],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-dc-34",
            "from": "a1-mgmt",
            "to": "noc",
            "width": 4.9,
            "color": "#94a3b8",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Monitoring",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "rackA1": {
          "x": 1543,
          "y": 1201
        },
        "rackA2": {
          "x": 2729,
          "y": 1201
        },
        "a1-pp": {
          "x": 1440,
          "y": 235
        },
        "a1-fpp": {
          "x": 2560,
          "y": 235
        },
        "a1-cm1": {
          "x": 1440,
          "y": 305
        },
        "a1-tor1": {
          "x": 1440,
          "y": 375
        },
        "a1-tor2": {
          "x": 1440,
          "y": 445
        },
        "a1-cm2": {
          "x": 1440,
          "y": 515
        },
        "a1-mgmt": {
          "x": 1440,
          "y": 585
        },
        "a1-edge": {
          "x": 1440,
          "y": 690
        },
        "a1-blank1": {
          "x": 1440,
          "y": 830
        },
        "a1-esx01": {
          "x": 1440,
          "y": 970
        },
        "a1-esx02": {
          "x": 1440,
          "y": 1110
        },
        "a1-esx03": {
          "x": 1440,
          "y": 1250
        },
        "a1-esx04": {
          "x": 1440,
          "y": 1390
        },
        "a1-db01": {
          "x": 1440,
          "y": 1530
        },
        "a1-db02": {
          "x": 1440,
          "y": 1670
        },
        "a1-kvm": {
          "x": 1440,
          "y": 1775
        },
        "a1-blank2": {
          "x": 1440,
          "y": 1915
        },
        "a1-bkp": {
          "x": 1440,
          "y": 2160
        },
        "a1-tape": {
          "x": 1440,
          "y": 2440
        },
        "a1-spare": {
          "x": 1440,
          "y": 2790
        },
        "a1-ats": {
          "x": 2560,
          "y": 3105
        },
        "a1-pdua": {
          "x": 1030,
          "y": 200
        },
        "a1-pdub": {
          "x": 1850,
          "y": 200
        },
        "a2-pp": {
          "x": 1440,
          "y": 235
        },
        "a2-fpp": {
          "x": 2560,
          "y": 235
        },
        "a2-cm1": {
          "x": 1440,
          "y": 305
        },
        "a2-spine1": {
          "x": 1440,
          "y": 375
        },
        "a2-spine2": {
          "x": 1440,
          "y": 445
        },
        "a2-edge": {
          "x": 1440,
          "y": 550
        },
        "a2-fw": {
          "x": 1440,
          "y": 690
        },
        "a2-ctrl": {
          "x": 1440,
          "y": 900
        },
        "a2-shelf1": {
          "x": 1440,
          "y": 1110
        },
        "a2-shelf2": {
          "x": 1440,
          "y": 1250
        },
        "a2-k8s1": {
          "x": 1440,
          "y": 1355
        },
        "a2-k8s2": {
          "x": 1440,
          "y": 1425
        },
        "a2-k8s3": {
          "x": 1440,
          "y": 1495
        },
        "a2-k8s4": {
          "x": 1440,
          "y": 1565
        },
        "a2-k8s5": {
          "x": 1440,
          "y": 1635
        },
        "a2-k8s6": {
          "x": 1440,
          "y": 1705
        },
        "a2-gpu": {
          "x": 1440,
          "y": 1950
        },
        "a2-blank": {
          "x": 1440,
          "y": 2160
        },
        "a2-console": {
          "x": 2560,
          "y": 3315
        },
        "a2-mgmt": {
          "x": 1440,
          "y": 3315
        },
        "a2-pdua": {
          "x": 1030,
          "y": 200
        },
        "a2-pdub": {
          "x": 1850,
          "y": 200
        },
        "carA": {
          "x": 802,
          "y": 561
        },
        "carB": {
          "x": 3115,
          "y": 561
        },
        "hqfiber": {
          "x": 2136,
          "y": 561
        },
        "offsite": {
          "x": 802,
          "y": 1916
        },
        "oob": {
          "x": 3470,
          "y": 1916
        },
        "noc": {
          "x": 2136,
          "y": 1916
        }
      },
      "sizes": {
        "rackA1": 267,
        "rackA2": 267,
        "a1-pp": 12,
        "a1-fpp": 12,
        "a1-cm1": 12,
        "a1-tor1": 18,
        "a1-tor2": 18,
        "a1-cm2": 12,
        "a1-mgmt": 18,
        "a1-edge": 37,
        "a1-blank1": 24,
        "a1-esx01": 37,
        "a1-esx02": 37,
        "a1-esx03": 37,
        "a1-esx04": 37,
        "a1-db01": 37,
        "a1-db02": 37,
        "a1-kvm": 12,
        "a1-blank2": 37,
        "a1-bkp": 73,
        "a1-tape": 73,
        "a1-spare": 73,
        "a1-ats": 18,
        "a1-pdua": 18,
        "a1-pdub": 18,
        "a2-pp": 12,
        "a2-fpp": 12,
        "a2-cm1": 12,
        "a2-spine1": 16,
        "a2-spine2": 16,
        "a2-edge": 32,
        "a2-fw": 32,
        "a2-ctrl": 65,
        "a2-shelf1": 32,
        "a2-shelf2": 32,
        "a2-k8s1": 16,
        "a2-k8s2": 16,
        "a2-k8s3": 16,
        "a2-k8s4": 16,
        "a2-k8s5": 16,
        "a2-k8s6": 16,
        "a2-gpu": 65,
        "a2-blank": 22,
        "a2-console": 16,
        "a2-mgmt": 16,
        "a2-pdua": 18,
        "a2-pdub": 18,
        "carA": 89,
        "carB": 89,
        "hqfiber": 74,
        "offsite": 74,
        "oob": 68,
        "noc": 68
      },
      "styles": {
        "rackA1": {
          "all": {
            "titleSize": 33,
            "subSize": 24
          }
        },
        "rackA2": {
          "all": {
            "titleSize": 33,
            "subSize": 24
          }
        },
        "a1-pp": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a1-fpp": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a1-cm1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a1-tor1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 16,
            "subOffsetX": 185,
            "subOffsetY": -24,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "a1-tor2": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 16,
            "subOffsetX": 185,
            "subOffsetY": -24,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "a1-cm2": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a1-mgmt": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 16,
            "subOffsetX": 185,
            "subOffsetY": -24,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "a1-edge": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "router-network"
            }
          }
        },
        "a1-blank1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 22,
            "subOffsetX": 185,
            "subOffsetY": -30
          }
        },
        "a1-esx01": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "a1-esx02": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "a1-esx03": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "a1-esx04": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "server"
            }
          }
        },
        "a1-db01": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "database"
            }
          }
        },
        "a1-db02": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43,
            "icon": {
              "library": "mdi",
              "name": "database"
            }
          }
        },
        "a1-kvm": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a1-blank2": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 35,
            "subOffsetX": 185,
            "subOffsetY": -43
          }
        },
        "a1-bkp": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 71,
            "subOffsetX": 185,
            "subOffsetY": -79,
            "icon": {
              "library": "mdi",
              "name": "backup-restore"
            }
          }
        },
        "a1-tape": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 71,
            "subOffsetX": 185,
            "subOffsetY": -79,
            "icon": {
              "library": "mdi",
              "name": "cassette"
            }
          }
        },
        "a1-spare": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 71,
            "subOffsetX": 185,
            "subOffsetY": -79
          }
        },
        "a1-ats": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 16,
            "subOffsetX": 185,
            "subOffsetY": -24
          }
        },
        "a2-pp": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a2-fpp": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a2-cm1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 10,
            "subOffsetX": 185,
            "subOffsetY": -18
          }
        },
        "a2-spine1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "a2-spine2": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "a2-edge": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 30,
            "subOffsetX": 185,
            "subOffsetY": -38,
            "icon": {
              "library": "mdi",
              "name": "router-network"
            }
          }
        },
        "a2-fw": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 30,
            "subOffsetX": 185,
            "subOffsetY": -38,
            "icon": {
              "library": "mdi",
              "name": "wall-fire"
            }
          }
        },
        "a2-ctrl": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 63,
            "subOffsetX": 185,
            "subOffsetY": -71,
            "icon": {
              "library": "mdi",
              "name": "database"
            }
          }
        },
        "a2-shelf1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 30,
            "subOffsetX": 185,
            "subOffsetY": -38
          }
        },
        "a2-shelf2": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 30,
            "subOffsetX": 185,
            "subOffsetY": -38
          }
        },
        "a2-k8s1": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "a2-k8s2": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "a2-k8s3": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "a2-k8s4": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "a2-k8s5": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "a2-k8s6": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "selfhst",
              "name": "kubernetes"
            }
          }
        },
        "a2-gpu": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 63,
            "subOffsetX": 185,
            "subOffsetY": -71,
            "icon": {
              "library": "mdi",
              "name": "expansion-card"
            }
          }
        },
        "a2-blank": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 20,
            "subOffsetX": 185,
            "subOffsetY": -28
          }
        },
        "a2-console": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "mdi",
              "name": "console"
            }
          }
        },
        "a2-mgmt": {
          "all": {
            "titleSize": 13,
            "subSize": 11,
            "titleOffsetX": 185,
            "titleOffsetY": 14,
            "subOffsetX": 185,
            "subOffsetY": -22,
            "icon": {
              "library": "mdi",
              "name": "switch"
            }
          }
        },
        "carA": {
          "all": {
            "titleSize": 33,
            "subSize": 24,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "carB": {
          "all": {
            "titleSize": 33,
            "subSize": 24,
            "icon": {
              "library": "mdi",
              "name": "earth"
            }
          }
        },
        "hqfiber": {
          "all": {
            "titleSize": 33,
            "subSize": 24,
            "icon": {
              "library": "mdi",
              "name": "transit-connection-variant"
            }
          }
        },
        "offsite": {
          "all": {
            "titleSize": 33,
            "subSize": 24,
            "icon": {
              "library": "mdi",
              "name": "safe"
            }
          }
        },
        "oob": {
          "all": {
            "titleSize": 33,
            "subSize": 24,
            "icon": {
              "library": "mdi",
              "name": "signal-cellular-3"
            }
          }
        },
        "noc": {
          "all": {
            "titleSize": 33,
            "subSize": 24,
            "icon": {
              "library": "mdi",
              "name": "monitor-dashboard"
            }
          }
        }
      },
      "legend": {
        "#22c55e": "Carrier A",
        "#eab308": "Carrier B",
        "#3b82f6": "100G spine",
        "#f97316": "Storage",
        "#94a3b8": "Out of band",
        "#a855f7": "Dark fiber to HQ",
        "#f59e0b": "Tape courier"
      },
      "rects": {
        "list": []
      },
      "texts": {
        "list": [
          {
            "id": "text-dc-1",
            "x": 150,
            "y": 218,
            "content": "Data Center Cage 4",
            "fontSize": 68,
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
            "id": "text-dc-2",
            "x": 150,
            "y": 293,
            "content": "Two racks with full elevations: 42U Rack A1 and 48U Rack A2",
            "fontSize": 30,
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
            "id": "text-dc-3",
            "x": 150,
            "y": 353,
            "content": "Open a rack to see the front and rear side by side, both PDUs and every cable leaving the rack",
            "fontSize": 24,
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
            "id": "text-dc-35",
            "x": 150,
            "y": 903,
            "content": "Rack A1  42U",
            "fontSize": 39,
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
            "id": "text-dc-36",
            "x": 150,
            "y": 963,
            "content": "Leaf switches, edge router 1,\nfour ESX hosts, two databases,\nbackup server and tape library.\nRear: fiber patch and transfer switch.\nPDU A and PDU B on the side rails.",
            "fontSize": 27,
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
            "id": "text-dc-37",
            "x": 3292,
            "y": 903,
            "content": "Rack A2  48U",
            "fontSize": 39,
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
            "id": "text-dc-38",
            "x": 3292,
            "y": 963,
            "content": "Spines, edge router 2, DC firewall,\nNVMe storage with two shelves,\nsix Kubernetes nodes and a GPU server.\nRear: fiber patch and console server.",
            "fontSize": 27,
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
        "list": []
      },
      "pageState": {
        "title": "Larkspur Logistics Network",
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
        "canvasHeight": 2200,
        "layerNames": {
          "layer1": "Physical",
          "layer2": "Routing",
          "layer3": "Security",
          "layer4": "Services"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "network",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "grid"
      },
      "k": 1.4822530245973882
    },
    {
      "id": "tab-corporate-floor",
      "name": "HQ Floor Plan",
      "nodes": {
        "fp-ap1": {
          "shape": "access-point",
          "name": "AP 1",
          "ip": "Ceiling, Wi Fi 6E",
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 476,
          "fovColor": "#3b82f6",
          "fovOpacity": 10,
          "fovGradient": true,
          "fovAnimationType": "rings",
          "fovAnimate": true,
          "fovSpeed": 5,
          "fovBorderColor": "#3b82f6",
          "fovBorderOpacity": 40,
          "fovBorderStyle": "dashed"
        },
        "fp-ap2": {
          "shape": "access-point",
          "name": "AP 2",
          "ip": "Ceiling, Wi Fi 6E",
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 476,
          "fovColor": "#3b82f6",
          "fovOpacity": 10,
          "fovGradient": true,
          "fovAnimationType": "rings",
          "fovAnimate": true,
          "fovSpeed": 5,
          "fovBorderColor": "#3b82f6",
          "fovBorderOpacity": 40,
          "fovBorderStyle": "dashed"
        },
        "fp-ap3": {
          "shape": "access-point",
          "name": "AP 3",
          "ip": "Conference",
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 404,
          "fovColor": "#3b82f6",
          "fovOpacity": 10,
          "fovGradient": true,
          "fovAnimationType": "rings",
          "fovAnimate": true,
          "fovSpeed": 5,
          "fovBorderColor": "#3b82f6",
          "fovBorderOpacity": 40,
          "fovBorderStyle": "dashed"
        },
        "fp-ap4": {
          "shape": "access-point",
          "name": "AP 4",
          "ip": "Break room",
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 404,
          "fovColor": "#3b82f6",
          "fovOpacity": 10,
          "fovGradient": true,
          "fovAnimationType": "rings",
          "fovAnimate": true,
          "fovSpeed": 5,
          "fovBorderColor": "#3b82f6",
          "fovBorderOpacity": 40,
          "fovBorderStyle": "dashed"
        },
        "fp-ap5": {
          "shape": "access-point",
          "name": "AP 5",
          "ip": "Corridor and lab",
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 433,
          "fovColor": "#3b82f6",
          "fovOpacity": 10,
          "fovGradient": true,
          "fovAnimationType": "rings",
          "fovAnimate": true,
          "fovSpeed": 5,
          "fovBorderColor": "#3b82f6",
          "fovBorderOpacity": 40,
          "fovBorderStyle": "dashed"
        },
        "fp-cam1": {
          "shape": "camera",
          "name": "Cam Lobby",
          "ip": "",
          "role": "",
          "tags": [],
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
          },
          "fovEnabled": true,
          "fovAngle": 80,
          "fovDistance": 433,
          "fovRotation": 45,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "fp-cam2": {
          "shape": "camera",
          "name": "Cam Corridor",
          "ip": "",
          "role": "",
          "tags": [],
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
          },
          "fovEnabled": true,
          "fovAngle": 80,
          "fovDistance": 433,
          "fovRotation": 270,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "fp-cam3": {
          "shape": "camera",
          "name": "Cam IT Closet",
          "ip": "",
          "role": "",
          "tags": [],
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
          },
          "fovEnabled": true,
          "fovAngle": 80,
          "fovDistance": 433,
          "fovRotation": 225,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "fp-idf": {
          "shape": "square",
          "name": "IDF Rack",
          "ip": "Access 1A, 1B",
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
        "fp-printer": {
          "shape": "square",
          "name": "MFP Printer",
          "ip": "Drop P1",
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
        "fp-tv": {
          "shape": "monitor",
          "name": "Video Bar",
          "ip": "Ceiling mic and camera",
          "role": "",
          "tags": [],
          "notes": [],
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
        "fp-desk": {
          "shape": "rectangle",
          "name": "Front Desk",
          "ip": "Drops R1, R2",
          "role": "",
          "tags": [
            "reception"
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
        "fp-mgr": {
          "shape": "rectangle",
          "name": "Desk",
          "ip": "Drop M1",
          "role": "",
          "tags": [],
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
        "fp-pod1": {
          "shape": "rounded-square",
          "name": "Pod 1",
          "ip": "Drops 1 to 6",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod2": {
          "shape": "rounded-square",
          "name": "Pod 2",
          "ip": "Drops 7 to 12",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod3": {
          "shape": "rounded-square",
          "name": "Pod 3",
          "ip": "Drops 13 to 18",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod4": {
          "shape": "rounded-square",
          "name": "Pod 4",
          "ip": "Drops 19 to 24",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod5": {
          "shape": "rounded-square",
          "name": "Pod 5",
          "ip": "Drops 25 to 30",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod6": {
          "shape": "rounded-square",
          "name": "Pod 6",
          "ip": "Drops 31 to 36",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod7": {
          "shape": "rounded-square",
          "name": "Pod 7",
          "ip": "Drops 37 to 42",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-pod8": {
          "shape": "rounded-square",
          "name": "Pod 8",
          "ip": "Drops 43 to 48",
          "role": "",
          "tags": [
            "desks"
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
          "groupId": "grp-pods",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "fp-train": {
          "shape": "monitor",
          "name": "Projector",
          "ip": "Drop T1",
          "role": "",
          "tags": [],
          "notes": [],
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
        "fp-bench": {
          "shape": "rectangle",
          "name": "Test Bench",
          "ip": "Drops L1 to L8",
          "role": "",
          "tags": [],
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
        "fp-visitor": {
          "shape": "circle",
          "name": "Visitor",
          "ip": "Badge V12",
          "role": "",
          "tags": [
            "visitor"
          ],
          "notes": [
            "Visitors sign in at the front desk, get a badge and are walked to the conference room. The recording shows the route."
          ],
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
        "fp-exit1": {
          "shape": "square",
          "name": "Exit",
          "ip": "Break room door",
          "role": "",
          "tags": [],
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
        "fp-exit2": {
          "shape": "square",
          "name": "Exit",
          "ip": "Lab door",
          "role": "",
          "tags": [],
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
            "id": "edge-floor-49",
            "from": "fp-idf",
            "to": "fp-ap3",
            "width": 4.8,
            "color": "#8b5cf6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "label": "Cat6A",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-floor-50",
            "from": "fp-idf",
            "to": "fp-printer",
            "width": 4.8,
            "color": "#14b8a6",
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
            "id": "edge-floor-51",
            "from": "fp-idf",
            "to": "fp-cam3",
            "width": 4.8,
            "color": "#f59e0b",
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
            "id": "edge-floor-52",
            "from": "fp-idf",
            "to": "fp-ap1",
            "width": 4.8,
            "color": "#8b5cf6",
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
            "id": "edge-floor-53",
            "from": "fp-idf",
            "to": "fp-ap2",
            "width": 4.8,
            "color": "#8b5cf6",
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
            "id": "edge-floor-54",
            "from": "fp-idf",
            "to": "fp-cam2",
            "width": 4.8,
            "color": "#f59e0b",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "label": "Camera run",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "custom-floor-55",
            "type": "custom",
            "color": "#ef4444",
            "width": 4.8,
            "lineStyle": "dashed",
            "direction": "forward",
            "points": [
              {
                "x": 527,
                "y": 678
              },
              {
                "x": 918,
                "y": 937
              },
              {
                "x": 1077,
                "y": 1543
              },
              {
                "x": 2367,
                "y": 1543
              },
              {
                "x": 2526,
                "y": 937
              },
              {
                "x": 2729,
                "y": 822
              }
            ],
            "notes": [],
            "label": "Visitor route"
          }
        ]
      },
      "positions": {
        "fp-ap1": {
          "x": 1396,
          "y": 879
        },
        "fp-ap2": {
          "x": 2062,
          "y": 879
        },
        "fp-ap3": {
          "x": 2816,
          "y": 764
        },
        "fp-ap4": {
          "x": 643,
          "y": 1427
        },
        "fp-ap5": {
          "x": 2439,
          "y": 1773
        },
        "fp-cam1": {
          "x": 338,
          "y": 995
        },
        "fp-cam2": {
          "x": 3743,
          "y": 1543
        },
        "fp-cam3": {
          "x": 3772,
          "y": 1125
        },
        "fp-idf": {
          "x": 3497,
          "y": 1312
        },
        "fp-printer": {
          "x": 2801,
          "y": 1312
        },
        "fp-tv": {
          "x": 2816,
          "y": 995
        },
        "fp-desk": {
          "x": 643,
          "y": 793
        },
        "fp-mgr": {
          "x": 3497,
          "y": 793
        },
        "fp-pod1": {
          "x": 1193,
          "y": 1096
        },
        "fp-pod2": {
          "x": 1512,
          "y": 1096
        },
        "fp-pod3": {
          "x": 1831,
          "y": 1096
        },
        "fp-pod4": {
          "x": 2149,
          "y": 1096
        },
        "fp-pod5": {
          "x": 1193,
          "y": 1312
        },
        "fp-pod6": {
          "x": 1512,
          "y": 1312
        },
        "fp-pod7": {
          "x": 1831,
          "y": 1312
        },
        "fp-pod8": {
          "x": 2149,
          "y": 1312
        },
        "fp-train": {
          "x": 1497,
          "y": 1788
        },
        "fp-bench": {
          "x": 3352,
          "y": 1802
        },
        "fp-visitor": {
          "x": 527,
          "y": 620
        },
        "fp-exit1": {
          "x": 324,
          "y": 1874
        },
        "fp-exit2": {
          "x": 3772,
          "y": 1874
        }
      },
      "sizes": {
        "fp-ap1": 43,
        "fp-ap2": 43,
        "fp-ap3": 43,
        "fp-ap4": 43,
        "fp-ap5": 43,
        "fp-cam1": 37,
        "fp-cam2": 37,
        "fp-cam3": 37,
        "fp-idf": 49,
        "fp-printer": 43,
        "fp-tv": 37,
        "fp-desk": 49,
        "fp-mgr": 43,
        "fp-pod1": 37,
        "fp-pod2": 37,
        "fp-pod3": 37,
        "fp-pod4": 37,
        "fp-pod5": 37,
        "fp-pod6": 37,
        "fp-pod7": 37,
        "fp-pod8": 37,
        "fp-train": 37,
        "fp-bench": 40,
        "fp-visitor": 26,
        "fp-exit1": 29,
        "fp-exit2": 29
      },
      "styles": {
        "fp-ap1": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "fp-ap2": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "fp-ap3": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "fp-ap4": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "fp-ap5": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "fp-cam1": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "fp-cam2": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "fp-cam3": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "fp-idf": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "server-network"
            }
          }
        },
        "fp-printer": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "printer"
            }
          }
        },
        "fp-tv": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "television"
            }
          }
        },
        "fp-desk": {
          "all": {
            "titleSize": 32,
            "subSize": 23
          }
        },
        "fp-mgr": {
          "all": {
            "titleSize": 32,
            "subSize": 23
          }
        },
        "fp-pod1": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod2": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod3": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod4": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod5": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod6": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod7": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-pod8": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#1e3a5f",
            "circleBorder": "#3b82f6"
          }
        },
        "fp-train": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "icon": {
              "library": "mdi",
              "name": "projector"
            }
          }
        },
        "fp-bench": {
          "all": {
            "titleSize": 32,
            "subSize": 23
          }
        },
        "fp-visitor": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#ef4444",
            "circleBorder": "#fecaca"
          }
        },
        "fp-exit1": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#166534",
            "circleBorder": "#22c55e",
            "icon": {
              "library": "mdi",
              "name": "exit-run"
            }
          }
        },
        "fp-exit2": {
          "all": {
            "titleSize": 32,
            "subSize": 23,
            "circleColor": "#166534",
            "circleBorder": "#22c55e",
            "icon": {
              "library": "mdi",
              "name": "exit-run"
            }
          }
        }
      },
      "legend": {
        "#8b5cf6": "Cat6A to an AP",
        "#14b8a6": "Copper drop",
        "#f59e0b": "Camera cabling",
        "#ef4444": "Visitor route"
      },
      "rects": {
        "list": [
          {
            "id": "rect-floor-4",
            "x": 266,
            "y": 447,
            "width": 724,
            "height": 605,
            "color": "#f59e0b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-7",
            "x": 990,
            "y": 447,
            "width": 1449,
            "height": 1009,
            "color": "#3b82f6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-10",
            "x": 2439,
            "y": 447,
            "width": 724,
            "height": 605,
            "color": "#a855f7",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-13",
            "x": 3163,
            "y": 447,
            "width": 667,
            "height": 605,
            "color": "#14b8a6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-15",
            "x": 266,
            "y": 1052,
            "width": 724,
            "height": 865,
            "color": "#22c55e",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-18",
            "x": 2439,
            "y": 1052,
            "width": 724,
            "height": 404,
            "color": "#64748b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-20",
            "x": 3163,
            "y": 1052,
            "width": 667,
            "height": 404,
            "color": "#ef4444",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-23",
            "x": 990,
            "y": 1456,
            "width": 2840,
            "height": 173,
            "color": "#475569",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-25",
            "x": 990,
            "y": 1629,
            "width": 1014,
            "height": 288,
            "color": "#ec4899",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-27",
            "x": 2004,
            "y": 1629,
            "width": 870,
            "height": 288,
            "color": "#64748b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-29",
            "x": 2874,
            "y": 1629,
            "width": 956,
            "height": 288,
            "color": "#06b6d4",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.08,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-32",
            "x": 246,
            "y": 427,
            "width": 3604,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-33",
            "x": 246,
            "y": 1917,
            "width": 3604,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-34",
            "x": 246,
            "y": 447,
            "width": 20,
            "height": 1470,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-35",
            "x": 3830,
            "y": 447,
            "width": 20,
            "height": 1470,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-36",
            "x": 990,
            "y": 447,
            "width": 20,
            "height": 432,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-37",
            "x": 990,
            "y": 995,
            "width": 20,
            "height": 461,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-38",
            "x": 266,
            "y": 1052,
            "width": 550,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-39",
            "x": 2439,
            "y": 447,
            "width": 20,
            "height": 432,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-40",
            "x": 2439,
            "y": 995,
            "width": 20,
            "height": 461,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-41",
            "x": 3163,
            "y": 447,
            "width": 20,
            "height": 1009,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-42",
            "x": 2439,
            "y": 1052,
            "width": 1391,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-43",
            "x": 1135,
            "y": 1456,
            "width": 2695,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-44",
            "x": 990,
            "y": 1629,
            "width": 812,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-45",
            "x": 1917,
            "y": 1629,
            "width": 1913,
            "height": 20,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-46",
            "x": 2004,
            "y": 1629,
            "width": 20,
            "height": 288,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-47",
            "x": 2874,
            "y": 1629,
            "width": 20,
            "height": 288,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-floor-48",
            "x": 990,
            "y": 1629,
            "width": 20,
            "height": 288,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          }
        ]
      },
      "texts": {
        "list": [
          {
            "id": "text-floor-1",
            "x": 150,
            "y": 216,
            "content": "HQ Floor 1 Plan",
            "fontSize": 66,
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
            "id": "text-floor-2",
            "x": 150,
            "y": 288,
            "content": "Rooms, Wi Fi coverage, cameras and network drops",
            "fontSize": 29,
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
            "id": "text-floor-5",
            "x": 301,
            "y": 513,
            "content": "Reception",
            "fontSize": 32,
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
            "id": "text-floor-6",
            "x": 301,
            "y": 557,
            "content": "Visitor check in",
            "fontSize": 22,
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
            "id": "text-floor-8",
            "x": 1025,
            "y": 513,
            "content": "Open Office",
            "fontSize": 32,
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
            "id": "text-floor-9",
            "x": 1025,
            "y": 557,
            "content": "48 desks, hot desking",
            "fontSize": 22,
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
            "id": "text-floor-11",
            "x": 2474,
            "y": 513,
            "content": "Conference Room",
            "fontSize": 32,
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
            "id": "text-floor-12",
            "x": 2474,
            "y": 557,
            "content": "16 seats, video bar",
            "fontSize": 22,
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
            "id": "text-floor-14",
            "x": 3198,
            "y": 513,
            "content": "Manager Office",
            "fontSize": 32,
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
            "id": "text-floor-16",
            "x": 301,
            "y": 1119,
            "content": "Break Room",
            "fontSize": 32,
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
            "id": "text-floor-17",
            "x": 301,
            "y": 1162,
            "content": "Kitchen and lounge",
            "fontSize": 22,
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
            "id": "text-floor-19",
            "x": 2474,
            "y": 1119,
            "content": "Print and Copy",
            "fontSize": 32,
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
            "id": "text-floor-21",
            "x": 3198,
            "y": 1119,
            "content": "IT Closet",
            "fontSize": 32,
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
            "id": "text-floor-22",
            "x": 3198,
            "y": 1162,
            "content": "IDF 1, badge access",
            "fontSize": 22,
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
            "id": "text-floor-24",
            "x": 1025,
            "y": 1522,
            "content": "Corridor",
            "fontSize": 32,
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
            "id": "text-floor-26",
            "x": 1025,
            "y": 1695,
            "content": "Training Room",
            "fontSize": 32,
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
            "id": "text-floor-28",
            "x": 2039,
            "y": 1695,
            "content": "Storage",
            "fontSize": 32,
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
            "id": "text-floor-30",
            "x": 2908,
            "y": 1695,
            "content": "Lab",
            "fontSize": 32,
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
            "id": "text-floor-31",
            "x": 2908,
            "y": 1739,
            "content": "Test benches",
            "fontSize": 22,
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
            "id": "text-floor-56",
            "x": 266,
            "y": 2033,
            "content": "Coverage rings are drawn from the AP placement survey. Camera cones show the field of view.\nDesk pods share one group, so they move together.",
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
        "list": [
          {
            "id": "img-floor-3",
            "name": "Evacuation sign",
            "x": 3020.5,
            "y": 2004,
            "width": 779,
            "height": 346,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NDAiIGhlaWdodD0iMjQwIiB2aWV3Qm94PSIwIDAgNTQwIDI0MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjUzNiIgaGVpZ2h0PSIyMzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48cmVjdCB4PSIyIiB5PSIyIiB3aWR0aD0iNTM2IiBoZWlnaHQ9Ijg0IiByeD0iMTYiIGZpbGw9IiNkYzI2MjYiLz48dGV4dCB4PSIzMiIgeT0iNTgiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzNiIgZm9udC13ZWlnaHQ9IjgwMCIgZmlsbD0iI2ZmZmZmZiI+SW4gY2FzZSBvZiBmaXJlPC90ZXh0Pjx0ZXh0IHg9IjMyIiB5PSIxMzAiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyNCIgZmlsbD0iI2UyZThmMCI+TGVhdmUgYnkgdGhlIGxvYmJ5IG9yIHRoZSBsYWIgZG9vcjwvdGV4dD48dGV4dCB4PSIzMiIgeT0iMTcwIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjQiIGZpbGw9IiNlMmU4ZjAiPk1lZXQgaW4gcGFya2luZyByb3cgQzwvdGV4dD48dGV4dCB4PSIzMiIgeT0iMjEwIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjQiIGZpbGw9IiNlMmU4ZjAiPkZpcmUgd2FyZGVuOiBQcml5YSwgZXh0ZW5zaW9uIDIxNDwvdGV4dD48L3N2Zz4=",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "Copy of the sign posted by every exit on floor 1."
            ],
            "baseWidth": 779,
            "baseHeight": 346
          }
        ]
      },
      "pageState": {
        "title": "Larkspur Logistics Network",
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
        "canvasHeight": 2500,
        "layerNames": {
          "layer1": "Network",
          "layer2": "Furniture",
          "layer3": "Safety",
          "layer4": "AV"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "floorplan",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "blueprint"
      },
      "k": 1.4416775884665793
    }
  ],
  "currentTabIndex": 0,
  "encryptedSections": {
    "Escalation contacts": {
      "encrypted": false,
      "data": "<h3>Escalation contacts</h3><table><thead><tr><th>Issue</th><th>First call</th><th>Then</th></tr></thead><tbody><tr><td>Internet down</td><td>NOC, extension 300</td><td>ISP A ticket line</td></tr><tr><td>Server or storage</td><td>Dana, infrastructure</td><td>Vendor support, contract 4471</td></tr><tr><td>Phones</td><td>Luis, voice</td><td>SIP provider</td></tr><tr><td>Building access</td><td>Facilities</td><td>Security desk</td></tr></tbody></table>"
    },
    "Maintenance windows": {
      "encrypted": false,
      "data": "<h3>Maintenance windows</h3><ul><li><b>Weekly:</b> Sunday 02:00 to 05:00, patches and firmware</li><li><b>Monthly:</b> first Saturday, data center work in Cage 4</li><li><b>Freeze:</b> the last two weeks of the quarter, no changes</li></ul><p>Every change needs a ticket and a rollback plan. Branch changes happen after 19:00 local time.</p>"
    },
    "Break glass accounts": {
      "encrypted": true,
      "data": "ENCRYPTED:{\"v\":2,\"kdf\":\"PBKDF2-SHA256\",\"iter\":600000,\"salt\":\"ZKTWREwb0a2QC350Yv2lmw==\",\"iv\":\"HQwvegsz8EWY4Fys\",\"ct\":\"3iwII0rHXBOayhTJzZ9laS8DJNJWy/xGomQ4yF7QQVnKf6uc2jo8bQaa+CgOOuSaq1TahAlRhjJE7izUa35s2Op3rUgWyqPf4BL351hxakGoVHGuVLxdf8mZFpo0myQ2luEAfoxCnLJgIiZpDqqEnPlWnyKMpFxDxFy99hycV6YvcExpDTYk/9zgXuXOxQ21ziegAn0JyAMary5qTMygtpcpTWux5rLwbvhft00xDWD9G06GE+82xlz3l62UM8AFyvZhqNJThF8pTiNI+czyQQGfbSQo1RYSktzFXVHrwVkoDFLYt9naqb6vw1Q7denbfM6FolaPg0Ng1jyMC2oL2xgs0lJEEn6cux3DoOhFPxs2R7pzHHKCJjsyLfoKNLLLzBRJp1fJf9DwKptF92jMrguWsbfDAtgLVb1kAS7RTV9R/KiBoi44fI1FS4ZT2xGLvlq17xQNWip/fy/eMlowUdvtqnBCShNTwGlNoU/3mZcf9rycjYJaStJQbb39BZPAxJ35eU/jH1dz1zfcMbvaG9iIo1OKTAzoyaozhus23Bgg0Rmsw+qC3Ypdn4OUGfYDJdMfehKAGMriD/hjW1QZWwDy2ifazBKO7+lDs/8pNnDsRdQwHgWUVkTum0e7GXbWgzv3dWDQkg==\"}"
    }
  },
  "auditLog": [
    {
      "timestamp": 1796682855710,
      "type": "export",
      "description": "Exported CSV: larkspur-logistics-network.csv",
      "details": {},
      "tab": "HQ"
    }
  ],
  "savedStyleSets": [],
  "recordings": [
    {
      "id": "rec-visitor-route",
      "name": "Visitor walked to the conference room",
      "created": "2026-12-07T12:00:00.000Z",
      "duration": 7600,
      "frames": [
        {
          "time": 0,
          "positions": {
            "fp-visitor": {
              "x": 527,
              "y": 620
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 100,
          "positions": {
            "fp-visitor": {
              "x": 527,
              "y": 620
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 200,
          "positions": {
            "fp-visitor": {
              "x": 527,
              "y": 620
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 300,
          "positions": {
            "fp-visitor": {
              "x": 527,
              "y": 620
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 400,
          "positions": {
            "fp-visitor": {
              "x": 533,
              "y": 626
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 500,
          "positions": {
            "fp-visitor": {
              "x": 553,
              "y": 646
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 600,
          "positions": {
            "fp-visitor": {
              "x": 585,
              "y": 678
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 700,
          "positions": {
            "fp-visitor": {
              "x": 617,
              "y": 709
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 800,
          "positions": {
            "fp-visitor": {
              "x": 637,
              "y": 729
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 900,
          "positions": {
            "fp-visitor": {
              "x": 643,
              "y": 735
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1000,
          "positions": {
            "fp-visitor": {
              "x": 643,
              "y": 735
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1100,
          "positions": {
            "fp-visitor": {
              "x": 643,
              "y": 735
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1200,
          "positions": {
            "fp-visitor": {
              "x": 643,
              "y": 735
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1300,
          "positions": {
            "fp-visitor": {
              "x": 643,
              "y": 735
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1400,
          "positions": {
            "fp-visitor": {
              "x": 643,
              "y": 735
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1500,
          "positions": {
            "fp-visitor": {
              "x": 650,
              "y": 740
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1600,
          "positions": {
            "fp-visitor": {
              "x": 670,
              "y": 755
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1700,
          "positions": {
            "fp-visitor": {
              "x": 704,
              "y": 780
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1800,
          "positions": {
            "fp-visitor": {
              "x": 752,
              "y": 815
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1900,
          "positions": {
            "fp-visitor": {
              "x": 809,
              "y": 857
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2000,
          "positions": {
            "fp-visitor": {
              "x": 857,
              "y": 892
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2100,
          "positions": {
            "fp-visitor": {
              "x": 891,
              "y": 917
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2200,
          "positions": {
            "fp-visitor": {
              "x": 911,
              "y": 932
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2300,
          "positions": {
            "fp-visitor": {
              "x": 918,
              "y": 937
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2400,
          "positions": {
            "fp-visitor": {
              "x": 922,
              "y": 952
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2500,
          "positions": {
            "fp-visitor": {
              "x": 934,
              "y": 997
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2600,
          "positions": {
            "fp-visitor": {
              "x": 953,
              "y": 1072
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2700,
          "positions": {
            "fp-visitor": {
              "x": 981,
              "y": 1176
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2800,
          "positions": {
            "fp-visitor": {
              "x": 1014,
              "y": 1304
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2900,
          "positions": {
            "fp-visitor": {
              "x": 1042,
              "y": 1408
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3000,
          "positions": {
            "fp-visitor": {
              "x": 1061,
              "y": 1483
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3100,
          "positions": {
            "fp-visitor": {
              "x": 1073,
              "y": 1528
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3200,
          "positions": {
            "fp-visitor": {
              "x": 1077,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3300,
          "positions": {
            "fp-visitor": {
              "x": 1088,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3400,
          "positions": {
            "fp-visitor": {
              "x": 1123,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3500,
          "positions": {
            "fp-visitor": {
              "x": 1180,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3600,
          "positions": {
            "fp-visitor": {
              "x": 1260,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3700,
          "positions": {
            "fp-visitor": {
              "x": 1364,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3800,
          "positions": {
            "fp-visitor": {
              "x": 1490,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3900,
          "positions": {
            "fp-visitor": {
              "x": 1639,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4000,
          "positions": {
            "fp-visitor": {
              "x": 1805,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4100,
          "positions": {
            "fp-visitor": {
              "x": 1954,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4200,
          "positions": {
            "fp-visitor": {
              "x": 2080,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4300,
          "positions": {
            "fp-visitor": {
              "x": 2184,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4400,
          "positions": {
            "fp-visitor": {
              "x": 2264,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4500,
          "positions": {
            "fp-visitor": {
              "x": 2321,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4600,
          "positions": {
            "fp-visitor": {
              "x": 2356,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4700,
          "positions": {
            "fp-visitor": {
              "x": 2367,
              "y": 1543
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4800,
          "positions": {
            "fp-visitor": {
              "x": 2371,
              "y": 1528
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4900,
          "positions": {
            "fp-visitor": {
              "x": 2383,
              "y": 1483
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5000,
          "positions": {
            "fp-visitor": {
              "x": 2402,
              "y": 1408
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5100,
          "positions": {
            "fp-visitor": {
              "x": 2430,
              "y": 1304
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5200,
          "positions": {
            "fp-visitor": {
              "x": 2463,
              "y": 1176
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5300,
          "positions": {
            "fp-visitor": {
              "x": 2491,
              "y": 1072
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5400,
          "positions": {
            "fp-visitor": {
              "x": 2510,
              "y": 997
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5500,
          "positions": {
            "fp-visitor": {
              "x": 2522,
              "y": 952
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5600,
          "positions": {
            "fp-visitor": {
              "x": 2526,
              "y": 937
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5700,
          "positions": {
            "fp-visitor": {
              "x": 2537,
              "y": 931
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5800,
          "positions": {
            "fp-visitor": {
              "x": 2571,
              "y": 911
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5900,
          "positions": {
            "fp-visitor": {
              "x": 2628,
              "y": 880
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6000,
          "positions": {
            "fp-visitor": {
              "x": 2684,
              "y": 848
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6100,
          "positions": {
            "fp-visitor": {
              "x": 2718,
              "y": 828
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6200,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6300,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6400,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6500,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6600,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6700,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6800,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6900,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7000,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7100,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7200,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7300,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7400,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7500,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7600,
          "positions": {
            "fp-visitor": {
              "x": 2729,
              "y": 822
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

# Larkspur Logistics Network

> Exported from The One File on 2026-12-07T22:34:15.718Z

## Legend

- #22c55e: ISP A fiber
- #eab308: ISP B coax
- #f43f5e: HA and state sync
- #3b82f6: 40G and 10G core
- #06b6d4: 10G distribution
- #14b8a6: 1G and PoE access
- #ef4444: DMZ
- #f97316: Storage network
- #8b5cf6: Wireless
- #ec4899: Voice VLAN 40

## Zone Legend

- #3b82f6: Wi Fi coverage
- #f59e0b: Camera view

## Layers

- layer1: Physical
- layer2: Routing
- layer3: Security
- layer4: Services

## Nodes

### ispa
- **Name:** ISP A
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
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1320, 315
- **Size:** 82
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"earth"}}}`

### ispb
- **Name:** ISP B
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
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2136, 315
- **Size:** 82
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"earth"}}}`

### fw1
- **Name:** FW 1 Active
- **IP:** 10.20.0.2
- **Role:** Edge firewall
- **Shape:** firewall
- **Tags:** `["edge","ha",{"type":"icon","library":"mdi","name":"shield-check"}]`
- **Layer:** layer3
- **MAC:** 02:00:5E:20:00:02
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1320, 673
- **Size:** 73
- **Notes:**
  - <h3>Edge firewall cluster</h3><p>Active and passive pair. State sync over a dedicated 10G link, both WAN circuits on each node.</p><table><thead><tr><th>Circuit</th><th>Block</th><th>Speed</th></tr></thead><tbody><tr><td>ISP A fiber</td><td>203.0.113.0/29</td><td>1 Gbps</td></tr><tr><td>ISP B coax</td><td>198.51.100.0/29</td><td>500 Mbps</td></tr></tbody></table><ul><li>SD WAN hub for every branch</li><li>DMZ on VLAN 100</li><li>IPS on, TLS inspection for user VLANs only</li></ul>
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"wall-fire"}}}`

### fw2
- **Name:** FW 2 Passive
- **IP:** 10.20.0.3
- **Role:** Edge firewall
- **Shape:** firewall
- **Tags:** edge; ha
- **Layer:** layer3
- **MAC:** 02:00:5E:20:00:03
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2136, 673
- **Size:** 73
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"wall-fire"}}}`

### core1
- **Name:** Core 1
- **IP:** 10.20.0.11
- **Role:** Core switch, stack member 1
- **Shape:** switch
- **Tags:** core
- **Layer:** layer2
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1320, 1030
- **Size:** 73
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### core2
- **Name:** Core 2
- **IP:** 10.20.0.12
- **Role:** Core switch, stack member 2
- **Shape:** switch
- **Tags:** core
- **Layer:** layer2
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2136, 1030
- **Size:** 73
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### dmzsw
- **Name:** DMZ Switch
- **IP:** 203.0.113.1
- **Role:** 
- **Shape:** switch
- **Tags:** dmz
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
- **Position:** 3388, 783
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### web
- **Name:** Web Server
- **IP:** 203.0.113.3
- **Role:** Customer portal
- **Shape:** server
- **Tags:** dmz; web
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3007, 645
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"web"}}}`

### mail
- **Name:** Mail Relay
- **IP:** 203.0.113.4
- **Role:** SMTP relay
- **Shape:** server
- **Tags:** dmz; mail
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3741, 645
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"email-fast"}}}`

### rproxy
- **Name:** Reverse Proxy
- **IP:** 203.0.113.5
- **Role:** TLS offload
- **Shape:** load-balancer
- **Tags:** dmz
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
- **Position:** 3007, 920
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"nginx"}}}`

### vpn
- **Name:** Remote Access
- **IP:** 203.0.113.6
- **Role:** Client VPN
- **Shape:** vpn
- **Tags:** dmz; vpn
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
- **Position:** 3741, 920
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"vpn"}}}`

### hv1
- **Name:** HV 01
- **IP:** 10.20.20.11
- **Role:** Hypervisor
- **Shape:** server
- **Tags:** cluster
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 340, 1003
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"server"}}}`

### hv2
- **Name:** HV 02
- **IP:** 10.20.20.12
- **Role:** Hypervisor
- **Shape:** server
- **Tags:** cluster
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 667, 1003
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"server"}}}`

### hv3
- **Name:** HV 03
- **IP:** 10.20.20.13
- **Role:** Hypervisor
- **Shape:** server
- **Tags:** cluster
- **Layer:** layer1
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":true,"protocol":"https","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 993, 1003
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"server"}}}`

### dc01
- **Name:** DC01
- **IP:** 10.20.20.21
- **Role:** Domain controller, DNS
- **Shape:** vm
- **Tags:** identity
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** hv1
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 340, 686
- **Size:** 52
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"account-key"}}}`

### fs01
- **Name:** FS01
- **IP:** 10.20.20.22
- **Role:** File server
- **Shape:** vm
- **Tags:** files
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** hv2
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 667, 686
- **Size:** 52
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"folder-network"}}}`

### erp01
- **Name:** ERP01
- **IP:** 10.20.20.23
- **Role:** ERP application
- **Shape:** vm
- **Tags:** erp
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Hosted On:** hv3
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 993, 686
- **Size:** 52
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"application-cog"}}}`

### srvsw
- **Name:** Server Switch
- **IP:** 10.20.0.21
- **Role:** 25G leaf
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 667, 1333
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### san
- **Name:** SAN
- **IP:** 10.20.21.10
- **Role:** iSCSI, 120 TB
- **Shape:** database
- **Tags:** storage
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
- **Position:** 340, 1333
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"database"}}}`

### bkp
- **Name:** Backup Appliance
- **IP:** 10.20.21.20
- **Role:** Immutable backups
- **Shape:** nas
- **Tags:** backup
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
- **Position:** 993, 1333
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"backup-restore"}}}`

### dist1
- **Name:** Dist Floor 1
- **IP:** 10.20.0.31
- **Role:** 
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 1524, 1388
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### dist2
- **Name:** Dist Floor 2
- **IP:** 10.20.0.32
- **Role:** 
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 1932, 1388
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### wlc
- **Name:** Wi Fi Controller
- **IP:** 10.20.10.5
- **Role:** Manages 18 APs
- **Shape:** router
- **Tags:** wifi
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
- **Position:** 2816, 1443
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"router-wireless"}}}`

### pbx
- **Name:** Call Manager
- **IP:** 10.20.40.5
- **Role:** SIP and voicemail
- **Shape:** server
- **Tags:** voice
- **Layer:** layer4
- **MAC:** 
- **Rack Unit:** 
- **U Height:** 1
- **Assigned Rack:** 
- **Rack Capacity:** 
- **Is Rack:** false
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3224, 1443
- **Size:** 60
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"phone-voip"}}}`

### sip
- **Name:** SIP Trunk
- **IP:** 
- **Role:** 30 channels
- **Shape:** cloud
- **Tags:** voice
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
- **Position:** 3632, 1443
- **Size:** 63
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"phone-classic"}}}`

### acc1a
- **Name:** Access 1A
- **IP:** 10.20.0.41
- **Role:** 48 port PoE
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 1320, 2006
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### acc1b
- **Name:** Access 1B
- **IP:** 10.20.0.42
- **Role:** 48 port PoE
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 1646, 2006
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### acc2a
- **Name:** Access 2A
- **IP:** 10.20.0.43
- **Role:** 48 port PoE
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 1973, 2006
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### acc2b
- **Name:** Access 2B
- **IP:** 10.20.0.44
- **Role:** 48 port PoE
- **Shape:** switch
- **Tags:** _none_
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
- **Position:** 2299, 2006
- **Size:** 57
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"switch"}}}`

### pcs
- **Name:** Desktops
- **IP:** VLAN 30
- **Role:** 
- **Shape:** pc
- **Tags:** _none_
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
- **Position:** 1320, 2226
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"desktop-classic"}}}`

### phones
- **Name:** IP Phones
- **IP:** VLAN 40
- **Role:** 
- **Shape:** phone
- **Tags:** voice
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
- **Position:** 1646, 2226
- **Size:** 44
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"deskphone"}}}`

### printer
- **Name:** Printers
- **IP:** VLAN 50
- **Role:** 
- **Shape:** printer
- **Tags:** _none_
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
- **Position:** 1973, 2226
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"printer"}}}`

### laptops
- **Name:** Docked Laptops
- **IP:** VLAN 30
- **Role:** 
- **Shape:** laptop
- **Tags:** _none_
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
- **Position:** 2299, 2226
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"laptop"}}}`

### ap1
- **Name:** AP Floor 1
- **IP:** 10.20.10.21
- **Role:** 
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
- **Position:** 2816, 2075
- **Size:** 54
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"access-point"}}}`

### ap2
- **Name:** AP Floor 2
- **IP:** 10.20.10.22
- **Role:** 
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
- **Position:** 3197, 2075
- **Size:** 54
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"access-point"}}}`

### ap3
- **Name:** AP Lobby
- **IP:** 10.20.10.23
- **Role:** 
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
- **Position:** 3578, 2075
- **Size:** 54
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"access-point"}}}`

## Connections

- ispa --> fw1
  - **ID:** edge-hq-19
  - **Label:** 1 Gbps fiber
  - **Color:** #22c55e
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- ispb --> fw2
  - **ID:** edge-hq-20
  - **Label:** 500 Mbps coax
  - **Color:** #eab308
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- fw1 (ha0) --> fw2 (ha0)
  - **ID:** edge-hq-21
  - **Label:** HA sync
  - **Color:** #f43f5e
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- fw1 --> core1
  - **ID:** edge-hq-22
  - **Label:** 10G
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- fw2 --> core2
  - **ID:** edge-hq-23
  - **Label:** 10G
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core1 --> core2
  - **ID:** edge-hq-24
  - **Label:** 40G stack
  - **Color:** #3b82f6
  - **Width:** 8.2
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- fw2 (port5) --> dmzsw
  - **ID:** edge-hq-25
  - **Label:** VLAN 100
  - **Color:** #ef4444
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dmzsw --> web
  - **ID:** edge-hq-26
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dmzsw --> mail
  - **ID:** edge-hq-27
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dmzsw --> rproxy
  - **ID:** edge-hq-28
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dmzsw --> vpn
  - **ID:** edge-hq-29
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core1 --> srvsw
  - **ID:** edge-hq-30
  - **Label:** 2 x 25G
  - **Color:** #3b82f6
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- srvsw --> hv1
  - **ID:** edge-hq-31
  - **Label:** 
  - **Color:** #3b82f6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- srvsw --> hv2
  - **ID:** edge-hq-32
  - **Label:** 
  - **Color:** #3b82f6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- srvsw --> hv3
  - **ID:** edge-hq-33
  - **Label:** 
  - **Color:** #3b82f6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- srvsw --> san
  - **ID:** edge-hq-34
  - **Label:** iSCSI
  - **Color:** #f97316
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- srvsw --> bkp
  - **ID:** edge-hq-35
  - **Label:** Backup
  - **Color:** #f97316
  - **Width:** 5.8
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core1 --> dist1
  - **ID:** edge-hq-36
  - **Label:** 10G
  - **Color:** #06b6d4
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core2 --> dist2
  - **ID:** edge-hq-37
  - **Label:** 10G
  - **Color:** #06b6d4
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core1 --> dist2
  - **ID:** edge-hq-38
  - **Label:** 
  - **Color:** #06b6d4
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- core2 --> dist1
  - **ID:** edge-hq-39
  - **Label:** 
  - **Color:** #06b6d4
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- core2 --> wlc
  - **ID:** edge-hq-40
  - **Label:** VLAN 10
  - **Color:** #8b5cf6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- core2 --> pbx
  - **ID:** edge-hq-41
  - **Label:** 
  - **Color:** #ec4899
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid
  - **Notes:**
    - Voice VLAN 40

- pbx --> sip
  - **ID:** edge-hq-42
  - **Label:** SIP over TLS
  - **Color:** #ec4899
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- dist1 --> acc1a
  - **ID:** edge-hq-43
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dist1 --> acc1b
  - **ID:** edge-hq-44
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dist2 --> acc2a
  - **ID:** edge-hq-45
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- dist2 --> acc2b
  - **ID:** edge-hq-46
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- acc1a --> pcs
  - **ID:** edge-hq-47
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- acc1b --> phones
  - **ID:** edge-hq-48
  - **Label:** 
  - **Color:** #ec4899
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- acc2a --> printer
  - **ID:** edge-hq-49
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- acc2b --> laptops
  - **ID:** edge-hq-50
  - **Label:** 
  - **Color:** #14b8a6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- acc2b (g1/0/47) --> ap1
  - **ID:** edge-hq-51
  - **Label:** PoE
  - **Color:** #8b5cf6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- wlc --> ap2
  - **ID:** edge-hq-52
  - **Label:** CAPWAP
  - **Color:** #8b5cf6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- wlc --> ap3
  - **ID:** edge-hq-53
  - **Label:** 
  - **Color:** #8b5cf6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- wlc --> ap1
  - **ID:** edge-hq-54
  - **Label:** 
  - **Color:** #8b5cf6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

## Zones

### rect-hq-4
- **Position:** 150, 466
- **Size:** 1034 x 1045
- **Color:** #3b82f6
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-hq-7
- **Position:** 2599, 439
- **Size:** 1251 x 605
- **Color:** #ef4444
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-hq-10
- **Position:** 2599, 1140
- **Size:** 1251 x 523
- **Color:** #ec4899
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-hq-13
- **Position:** 1157, 1773
- **Size:** 1306 x 577
- **Color:** #14b8a6
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

### rect-hq-16
- **Position:** 2599, 1773
- **Size:** 1251 x 577
- **Color:** #8b5cf6
- **Style:** filled
- **Line Style:** dashed
- **Border Width:** 2
- **Fill Opacity:** 0.12

## Text Labels

### text-hq-1
- **Position:** 177, 260
- **Content:** Larkspur Logistics HQ
- **Font Size:** 63
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-2
- **Position:** 177, 329
- **Content:** Internet edge, DMZ, core, server room, Wi Fi and voice
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-5
- **Position:** 183, 530
- **Content:** Server Room
- **Font Size:** 41
- **Color:** #3b82f6
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-6
- **Position:** 183, 582
- **Content:** VLAN 20  10.20.20.0/24
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-8
- **Position:** 2631, 502
- **Content:** DMZ  VLAN 100
- **Font Size:** 41
- **Color:** #ef4444
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-9
- **Position:** 2631, 554
- **Content:** 203.0.113.0/29 published services
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-11
- **Position:** 2631, 1203
- **Content:** Wi Fi and Voice
- **Font Size:** 41
- **Color:** #ec4899
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-12
- **Position:** 2631, 1256
- **Content:** Controllers and call control
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-14
- **Position:** 1189, 1836
- **Content:** Floors 1 and 2
- **Font Size:** 41
- **Color:** #14b8a6
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-15
- **Position:** 1189, 1888
- **Content:** User VLAN 30, voice VLAN 40, print VLAN 50
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-17
- **Position:** 2631, 1836
- **Content:** Access Points
- **Font Size:** 41
- **Color:** #8b5cf6
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-18
- **Position:** 2631, 1888
- **Content:** Corporate, guest and IoT SSIDs
- **Font Size:** 27
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-55
- **Position:** 544, 1704
- **Content:** Site summary
- **Font Size:** 33
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-hq-56
- **Position:** 544, 1759
- **Content:** VLAN 10  Management<br>VLAN 20  Servers<br>VLAN 30  Users<br>VLAN 40  Voice<br>VLAN 50  Printers<br>VLAN 100  DMZ<br><br>220 staff, 2 floors, 18 APs
- **Font Size:** 24
- **Color:** #cbd5e1
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

## Images

### img-hq-3
- **Position:** 3210.5, 151.5
- **Size:** 639 x 229
- **Name:** Company badge
- **Opacity:** 1
- **Border:** none
- **Shadow:** none
- **Source:** data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMjAwIiB2aWV3Qm94PSIwIDAgNTYwIDIwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIxOTYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMDAiIGN5PSIxMDAiIHI9IjY0IiBmaWxsPSIjZjU5ZTBiIiBvcGFjaXR5PSIwLjE4IiBzdHJva2U9IiNmNTllMGIiIHN0cm9rZS13aWR0aD0iNiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTI0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iNjgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmNTllMGIiIHRleHQtYW5jaG9yPSJtaWRkbGUiPkw8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSI5NiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjQwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5Ij5MYXJrc3B1ciBMb2dpc3RpY3M8L3RleHQ+PHRleHQgeD0iMTkwIiB5PSIxNDIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyNCIgZmlsbD0iIzk0YTNiOCI+SFEgbmV0d29yaywgMjIwIHN0YWZmPC90ZXh0Pjwvc3ZnPg==
- **Base Width:** 639
- **Base Height:** 229

