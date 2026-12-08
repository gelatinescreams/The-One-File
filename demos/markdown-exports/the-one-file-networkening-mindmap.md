<!--THEONEFILE_CONFIG
{
  "nodeData": {
    "root": {
      "shape": "circle",
      "name": "Homelab 2027",
      "ip": "Quieter, safer, cheaper to run",
      "role": "",
      "tags": [],
      "notes": [
        "<h3>Goals</h3><ol><li>Under 150 W idle for the whole rack</li><li>Every service behind SSO</li><li>Tested restores every quarter</li></ol><p><b>Budget:</b> 1,800 for the year.</p>"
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
    "net": {
      "shape": "rounded-square",
      "name": "Network",
      "ip": "Q1",
      "role": "",
      "tags": [
        "q1"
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
      "groupId": "grp-net",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "net-0": {
      "shape": "pill",
      "name": "10G to the office",
      "ip": "Q1, fiber run",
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
      "groupId": "grp-net",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "net-1": {
      "shape": "pill",
      "name": "Split IoT VLAN",
      "ip": "Cameras on their own",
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
      "groupId": "grp-net",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "net-2": {
      "shape": "pill",
      "name": "IPv6 everywhere",
      "ip": "Prefix delegation",
      "role": "",
      "tags": [],
      "notes": [
        "<ul><li>Ask ISP for a /56</li><li>One /64 per VLAN</li><li>Firewall rules first</li></ul>"
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer2",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": "grp-net",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "net-3": {
      "shape": "pill",
      "name": "Second WAN",
      "ip": "LTE failover",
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
      "groupId": "grp-net",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "storage": {
      "shape": "rounded-square",
      "name": "Storage",
      "ip": "Q2",
      "role": "",
      "tags": [
        "q2"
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
      "groupId": "grp-storage",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "storage-0": {
      "shape": "pill",
      "name": "Replace 4 TB disks",
      "ip": "Move to 3 x 16 TB",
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
      "groupId": "grp-storage",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "storage-1": {
      "shape": "pill",
      "name": "Offsite copy",
      "ip": "Friend's house, encrypted",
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
      "groupId": "grp-storage",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "storage-2": {
      "shape": "pill",
      "name": "Restore drills",
      "ip": "Every quarter",
      "role": "",
      "tags": [],
      "notes": [
        "<h3>Restore drill</h3><ol><li>Pick a random VM</li><li>Restore to a scratch host</li><li>Time it and write it down</li></ol>"
      ],
      "mac": "",
      "rackUnit": "",
      "uHeight": "1",
      "layer": "layer4",
      "assignedRack": "",
      "hostedOn": "",
      "isRack": false,
      "locked": false,
      "groupId": "grp-storage",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "compute": {
      "shape": "rounded-square",
      "name": "Compute",
      "ip": "Q2 to Q3",
      "role": "",
      "tags": [
        "q3"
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
      "groupId": "grp-compute",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "compute-0": {
      "shape": "pill",
      "name": "Retire old tower",
      "ip": "Saves about 60 W",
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
      "groupId": "grp-compute",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "compute-1": {
      "shape": "pill",
      "name": "Three node mini PC cluster",
      "ip": "Proxmox with Ceph",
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
      "groupId": "grp-compute",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "compute-2": {
      "shape": "pill",
      "name": "GPU box",
      "ip": "Only if prices drop",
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
      "groupId": "grp-compute",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "security": {
      "shape": "rounded-square",
      "name": "Security",
      "ip": "All year",
      "role": "",
      "tags": [
        "ongoing"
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
      "groupId": "grp-security",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "security-0": {
      "shape": "pill",
      "name": "Single sign on",
      "ip": "Authentik in front of everything",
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
      "groupId": "grp-security",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "security-1": {
      "shape": "pill",
      "name": "Hardware keys",
      "ip": "Two per person",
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
      "groupId": "grp-security",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "security-2": {
      "shape": "pill",
      "name": "Vulnerability scans",
      "ip": "Monthly, report to Notes",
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
      "groupId": "grp-security",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "security-3": {
      "shape": "pill",
      "name": "Secrets manager",
      "ip": "Move API keys out of compose files",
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
      "groupId": "grp-security",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "auto": {
      "shape": "rounded-square",
      "name": "Automation",
      "ip": "Q3",
      "role": "",
      "tags": [
        "q3"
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
      "groupId": "grp-auto",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "auto-0": {
      "shape": "pill",
      "name": "Infrastructure as code",
      "ip": "Terraform and Ansible",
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
      "groupId": "grp-auto",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "auto-1": {
      "shape": "pill",
      "name": "Auto updates",
      "ip": "Staged, canary first",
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
      "groupId": "grp-auto",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "auto-2": {
      "shape": "pill",
      "name": "Status page",
      "ip": "Public, read only",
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
      "groupId": "grp-auto",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "learn": {
      "shape": "rounded-square",
      "name": "Learning",
      "ip": "Q4",
      "role": "",
      "tags": [
        "q4"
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
      "groupId": "grp-learn",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "learn-0": {
      "shape": "pill",
      "name": "Kubernetes cert",
      "ip": "Study 4 hours a week",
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
      "groupId": "grp-learn",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "learn-1": {
      "shape": "pill",
      "name": "Blog the build",
      "ip": "One post a month",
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
      "groupId": "grp-learn",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "learn-2": {
      "shape": "pill",
      "name": "Teach a workshop",
      "ip": "Local maker space",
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
      "groupId": "grp-learn",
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
        "id": "edge-roadmap-3",
        "from": "root",
        "to": "net",
        "width": 7,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "Budget 300",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-4",
        "from": "net",
        "to": "net-0",
        "width": 3.5,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-5",
        "from": "net",
        "to": "net-1",
        "width": 3.5,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "done in Jan",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-6",
        "from": "net",
        "to": "net-2",
        "width": 3.5,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-7",
        "from": "net",
        "to": "net-3",
        "width": 3.5,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "maybe",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-8",
        "from": "root",
        "to": "storage",
        "width": 7,
        "color": "#f97316",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "Budget 600",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-9",
        "from": "storage",
        "to": "storage-0",
        "width": 3.5,
        "color": "#f97316",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "600",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-10",
        "from": "storage",
        "to": "storage-1",
        "width": 3.5,
        "color": "#f97316",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-11",
        "from": "storage",
        "to": "storage-2",
        "width": 3.5,
        "color": "#f97316",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-12",
        "from": "root",
        "to": "compute",
        "width": 7,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "Budget 900",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-13",
        "from": "compute",
        "to": "compute-0",
        "width": 3.5,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-14",
        "from": "compute",
        "to": "compute-1",
        "width": 3.5,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "900",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-15",
        "from": "compute",
        "to": "compute-2",
        "width": 3.5,
        "color": "#22c55e",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "maybe",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-16",
        "from": "root",
        "to": "security",
        "width": 7,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "Top priority",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-17",
        "from": "security",
        "to": "security-0",
        "width": 3.5,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "first",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-18",
        "from": "security",
        "to": "security-1",
        "width": 3.5,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-19",
        "from": "security",
        "to": "security-2",
        "width": 3.5,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-20",
        "from": "security",
        "to": "security-3",
        "width": 3.5,
        "color": "#ef4444",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-21",
        "from": "root",
        "to": "auto",
        "width": 7,
        "color": "#a855f7",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "Saves time",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-22",
        "from": "auto",
        "to": "auto-0",
        "width": 3.5,
        "color": "#a855f7",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-23",
        "from": "auto",
        "to": "auto-1",
        "width": 3.5,
        "color": "#a855f7",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-24",
        "from": "auto",
        "to": "auto-2",
        "width": 3.5,
        "color": "#a855f7",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-25",
        "from": "root",
        "to": "learn",
        "width": 7,
        "color": "#eab308",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "Free",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-26",
        "from": "learn",
        "to": "learn-0",
        "width": 3.5,
        "color": "#eab308",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-27",
        "from": "learn",
        "to": "learn-1",
        "width": 3.5,
        "color": "#eab308",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-roadmap-28",
        "from": "learn",
        "to": "learn-2",
        "width": 3.5,
        "color": "#eab308",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "curved",
        "label": "spring",
        "_pairIndex": 0,
        "_pairTotal": 1
      }
    ]
  },
  "rectData": {
    "list": []
  },
  "textData": {
    "list": [
      {
        "id": "text-roadmap-1",
        "x": 150,
        "y": 232,
        "content": "Homelab Roadmap 2027",
        "fontSize": 60,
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
        "id": "text-roadmap-2",
        "x": 150,
        "y": 297,
        "content": "Brainstorm for next year. Each branch is a group, so it moves as one.",
        "fontSize": 26,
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
        "id": "text-roadmap-29",
        "x": 150,
        "y": 2110,
        "content": "Colours follow the branch. Line labels show the budget. Layers sort ideas into Ideas, Planned, Doing and Done.",
        "fontSize": 23,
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
  "imageData": {
    "list": [
      {
        "id": "img-roadmap-30",
        "name": "Budget chart",
        "x": 3082,
        "y": 150.5,
        "width": 762,
        "height": 517,
        "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMzgwIiB2aWV3Qm94PSIwIDAgNTYwIDM4MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIzNzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48dGV4dCB4PSIzMiIgeT0iNTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2YxZjVmOSI+QnVkZ2V0IDIwMjc8L3RleHQ+PHBhdGggZD0iTTE3MC4wIDEwMC4wIEExMTAgMTEwIDAgMCAxIDE3MC4wIDMyMC4wIiBmaWxsPSJub25lIiBzdHJva2U9IiMyMmM1NWUiIHN0cm9rZS13aWR0aD0iNDYiLz48cmVjdCB4PSIzMzAiIHk9IjExMCIgd2lkdGg9IjIyIiBoZWlnaHQ9IjIyIiByeD0iNCIgZmlsbD0iIzIyYzU1ZSIvPjx0ZXh0IHg9IjM2NCIgeT0iMTI4IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjIiIGZpbGw9IiNjYmQ1ZTEiPkNvbXB1dGUgIDkwMDwvdGV4dD48cGF0aCBkPSJNMTcwLjAgMzIwLjAgQTExMCAxMTAgMCAwIDEgNzQuNyAxNTUuMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZjk3MzE2IiBzdHJva2Utd2lkdGg9IjQ2Ii8+PHJlY3QgeD0iMzMwIiB5PSIxNTQiIHdpZHRoPSIyMiIgaGVpZ2h0PSIyMiIgcng9IjQiIGZpbGw9IiNmOTczMTYiLz48dGV4dCB4PSIzNjQiIHk9IjE3MiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjIyIiBmaWxsPSIjY2JkNWUxIj5TdG9yYWdlICA2MDA8L3RleHQ+PHBhdGggZD0iTTc0LjcgMTU1LjAgQTExMCAxMTAgMCAwIDEgMTcwLjAgMTAwLjAiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzNiODJmNiIgc3Ryb2tlLXdpZHRoPSI0NiIvPjxyZWN0IHg9IjMzMCIgeT0iMTk4IiB3aWR0aD0iMjIiIGhlaWdodD0iMjIiIHJ4PSI0IiBmaWxsPSIjM2I4MmY2Ii8+PHRleHQgeD0iMzY0IiB5PSIyMTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMiIgZmlsbD0iI2NiZDVlMSI+TmV0d29yayAgMzAwPC90ZXh0Pjwvc3ZnPg==",
        "opacity": 1,
        "border": "none",
        "shadow": "none",
        "notes": [
          "1,800 for the year. Learning and security tools are free or already paid for."
        ],
        "baseWidth": 762,
        "baseHeight": 517
      }
    ]
  },
  "edgeLegend": {
    "#3b82f6": "Network",
    "#f97316": "Storage",
    "#22c55e": "Compute",
    "#ef4444": "Security",
    "#a855f7": "Automation",
    "#eab308": "Learning"
  },
  "zoneLegend": {},
  "zonePresets": {},
  "nodePositions": {
    "root": {
      "x": 1972,
      "y": 1321
    },
    "net": {
      "x": 1227,
      "y": 1321
    },
    "net-0": {
      "x": 868,
      "y": 1675
    },
    "net-1": {
      "x": 688,
      "y": 1457
    },
    "net-2": {
      "x": 688,
      "y": 1185
    },
    "net-3": {
      "x": 868,
      "y": 967
    },
    "storage": {
      "x": 1600,
      "y": 844
    },
    "storage-0": {
      "x": 1089,
      "y": 654
    },
    "storage-1": {
      "x": 1310,
      "y": 463
    },
    "storage-2": {
      "x": 1641,
      "y": 395
    },
    "compute": {
      "x": 2345,
      "y": 844
    },
    "compute-0": {
      "x": 2304,
      "y": 395
    },
    "compute-1": {
      "x": 2635,
      "y": 463
    },
    "compute-2": {
      "x": 2856,
      "y": 654
    },
    "security": {
      "x": 2718,
      "y": 1321
    },
    "security-0": {
      "x": 3077,
      "y": 967
    },
    "security-1": {
      "x": 3256,
      "y": 1185
    },
    "security-2": {
      "x": 3256,
      "y": 1457
    },
    "security-3": {
      "x": 3077,
      "y": 1675
    },
    "auto": {
      "x": 2345,
      "y": 1797
    },
    "auto-0": {
      "x": 2856,
      "y": 1988
    },
    "auto-1": {
      "x": 2635,
      "y": 2178
    },
    "auto-2": {
      "x": 2304,
      "y": 2247
    },
    "learn": {
      "x": 1600,
      "y": 1797
    },
    "learn-0": {
      "x": 1641,
      "y": 2247
    },
    "learn-1": {
      "x": 1310,
      "y": 2178
    },
    "learn-2": {
      "x": 1089,
      "y": 1988
    }
  },
  "nodeSizes": {
    "root": 136,
    "net": 71,
    "net-0": 49,
    "net-1": 49,
    "net-2": 49,
    "net-3": 49,
    "storage": 71,
    "storage-0": 49,
    "storage-1": 49,
    "storage-2": 49,
    "compute": 71,
    "compute-0": 49,
    "compute-1": 49,
    "compute-2": 49,
    "security": 71,
    "security-0": 49,
    "security-1": 49,
    "security-2": 49,
    "security-3": 49,
    "auto": 71,
    "auto-0": 49,
    "auto-1": 49,
    "auto-2": 49,
    "learn": 71,
    "learn-0": 49,
    "learn-1": 49,
    "learn-2": 49
  },
  "nodeStyles": {
    "root": {
      "all": {
        "titleSize": 41,
        "subSize": 23,
        "circleColor": "#0f172a",
        "circleBorder": "#e2e8f0"
      }
    },
    "net": {
      "all": {
        "titleSize": 33,
        "subSize": 20,
        "circleColor": "#1b3563",
        "circleBorder": "#3b82f6",
        "titleColor": "#3b82f6"
      }
    },
    "net-0": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#3b82f6",
        "subColor": "#94a3b8"
      }
    },
    "net-1": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#3b82f6",
        "subColor": "#94a3b8"
      }
    },
    "net-2": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#3b82f6",
        "subColor": "#94a3b8"
      }
    },
    "net-3": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#3b82f6",
        "subColor": "#94a3b8"
      }
    },
    "storage": {
      "all": {
        "titleSize": 33,
        "subSize": 20,
        "circleColor": "#513124",
        "circleBorder": "#f97316",
        "titleColor": "#f97316"
      }
    },
    "storage-0": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#f97316",
        "subColor": "#94a3b8"
      }
    },
    "storage-1": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#f97316",
        "subColor": "#94a3b8"
      }
    },
    "storage-2": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#f97316",
        "subColor": "#94a3b8"
      }
    },
    "compute": {
      "all": {
        "titleSize": 33,
        "subSize": 20,
        "circleColor": "#144839",
        "circleBorder": "#22c55e",
        "titleColor": "#22c55e"
      }
    },
    "compute-0": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#22c55e",
        "subColor": "#94a3b8"
      }
    },
    "compute-1": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#22c55e",
        "subColor": "#94a3b8"
      }
    },
    "compute-2": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#22c55e",
        "subColor": "#94a3b8"
      }
    },
    "security": {
      "all": {
        "titleSize": 33,
        "subSize": 20,
        "circleColor": "#4e2431",
        "circleBorder": "#ef4444",
        "titleColor": "#ef4444"
      }
    },
    "security-0": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#ef4444",
        "subColor": "#94a3b8"
      }
    },
    "security-1": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#ef4444",
        "subColor": "#94a3b8"
      }
    },
    "security-2": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#ef4444",
        "subColor": "#94a3b8"
      }
    },
    "security-3": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#ef4444",
        "subColor": "#94a3b8"
      }
    },
    "auto": {
      "all": {
        "titleSize": 33,
        "subSize": 20,
        "circleColor": "#3a2863",
        "circleBorder": "#a855f7",
        "titleColor": "#a855f7"
      }
    },
    "auto-0": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#a855f7",
        "subColor": "#94a3b8"
      }
    },
    "auto-1": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#a855f7",
        "subColor": "#94a3b8"
      }
    },
    "auto-2": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#a855f7",
        "subColor": "#94a3b8"
      }
    },
    "learn": {
      "all": {
        "titleSize": 33,
        "subSize": 20,
        "circleColor": "#4c4320",
        "circleBorder": "#eab308",
        "titleColor": "#eab308"
      }
    },
    "learn-0": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#eab308",
        "subColor": "#94a3b8"
      }
    },
    "learn-1": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#eab308",
        "subColor": "#94a3b8"
      }
    },
    "learn-2": {
      "all": {
        "titleSize": 25,
        "subSize": 22,
        "circleColor": "#111827",
        "circleBorder": "#eab308",
        "subColor": "#94a3b8"
      }
    }
  },
  "iconCache": {},
  "page": {
    "title": "Homelab Roadmap 2027",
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
    "canvasGridEnabled": false,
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
      "layer1": "Ideas",
      "layer2": "Planned",
      "layer3": "Doing",
      "layer4": "Done"
    },
    "markDuplicateIps": false,
    "showHostedOnLinks": true,
    "mappingMode": "mindmap",
    "autoPingEnabled": false,
    "autoPingInterval": 60,
    "canvasTemplate": "none"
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
    "tab-mindmap-sprint": {
      "zoom": 0.9101941747572816,
      "panX": -197.33333333333303,
      "panY": -48
    }
  },
  "documentTabs": [
    {
      "id": "main",
      "name": "Roadmap",
      "nodes": {
        "root": {
          "shape": "circle",
          "name": "Homelab 2027",
          "ip": "Quieter, safer, cheaper to run",
          "role": "",
          "tags": [],
          "notes": [
            "<h3>Goals</h3><ol><li>Under 150 W idle for the whole rack</li><li>Every service behind SSO</li><li>Tested restores every quarter</li></ol><p><b>Budget:</b> 1,800 for the year.</p>"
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
        "net": {
          "shape": "rounded-square",
          "name": "Network",
          "ip": "Q1",
          "role": "",
          "tags": [
            "q1"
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
          "groupId": "grp-net",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "net-0": {
          "shape": "pill",
          "name": "10G to the office",
          "ip": "Q1, fiber run",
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
          "groupId": "grp-net",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "net-1": {
          "shape": "pill",
          "name": "Split IoT VLAN",
          "ip": "Cameras on their own",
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
          "groupId": "grp-net",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "net-2": {
          "shape": "pill",
          "name": "IPv6 everywhere",
          "ip": "Prefix delegation",
          "role": "",
          "tags": [],
          "notes": [
            "<ul><li>Ask ISP for a /56</li><li>One /64 per VLAN</li><li>Firewall rules first</li></ul>"
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer2",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": "grp-net",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "net-3": {
          "shape": "pill",
          "name": "Second WAN",
          "ip": "LTE failover",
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
          "groupId": "grp-net",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "storage": {
          "shape": "rounded-square",
          "name": "Storage",
          "ip": "Q2",
          "role": "",
          "tags": [
            "q2"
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
          "groupId": "grp-storage",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "storage-0": {
          "shape": "pill",
          "name": "Replace 4 TB disks",
          "ip": "Move to 3 x 16 TB",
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
          "groupId": "grp-storage",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "storage-1": {
          "shape": "pill",
          "name": "Offsite copy",
          "ip": "Friend's house, encrypted",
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
          "groupId": "grp-storage",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "storage-2": {
          "shape": "pill",
          "name": "Restore drills",
          "ip": "Every quarter",
          "role": "",
          "tags": [],
          "notes": [
            "<h3>Restore drill</h3><ol><li>Pick a random VM</li><li>Restore to a scratch host</li><li>Time it and write it down</li></ol>"
          ],
          "mac": "",
          "rackUnit": "",
          "uHeight": "1",
          "layer": "layer4",
          "assignedRack": "",
          "hostedOn": "",
          "isRack": false,
          "locked": false,
          "groupId": "grp-storage",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "compute": {
          "shape": "rounded-square",
          "name": "Compute",
          "ip": "Q2 to Q3",
          "role": "",
          "tags": [
            "q3"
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
          "groupId": "grp-compute",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "compute-0": {
          "shape": "pill",
          "name": "Retire old tower",
          "ip": "Saves about 60 W",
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
          "groupId": "grp-compute",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "compute-1": {
          "shape": "pill",
          "name": "Three node mini PC cluster",
          "ip": "Proxmox with Ceph",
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
          "groupId": "grp-compute",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "compute-2": {
          "shape": "pill",
          "name": "GPU box",
          "ip": "Only if prices drop",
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
          "groupId": "grp-compute",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "security": {
          "shape": "rounded-square",
          "name": "Security",
          "ip": "All year",
          "role": "",
          "tags": [
            "ongoing"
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
          "groupId": "grp-security",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "security-0": {
          "shape": "pill",
          "name": "Single sign on",
          "ip": "Authentik in front of everything",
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
          "groupId": "grp-security",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "security-1": {
          "shape": "pill",
          "name": "Hardware keys",
          "ip": "Two per person",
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
          "groupId": "grp-security",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "security-2": {
          "shape": "pill",
          "name": "Vulnerability scans",
          "ip": "Monthly, report to Notes",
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
          "groupId": "grp-security",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "security-3": {
          "shape": "pill",
          "name": "Secrets manager",
          "ip": "Move API keys out of compose files",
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
          "groupId": "grp-security",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "auto": {
          "shape": "rounded-square",
          "name": "Automation",
          "ip": "Q3",
          "role": "",
          "tags": [
            "q3"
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
          "groupId": "grp-auto",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "auto-0": {
          "shape": "pill",
          "name": "Infrastructure as code",
          "ip": "Terraform and Ansible",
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
          "groupId": "grp-auto",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "auto-1": {
          "shape": "pill",
          "name": "Auto updates",
          "ip": "Staged, canary first",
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
          "groupId": "grp-auto",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "auto-2": {
          "shape": "pill",
          "name": "Status page",
          "ip": "Public, read only",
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
          "groupId": "grp-auto",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "learn": {
          "shape": "rounded-square",
          "name": "Learning",
          "ip": "Q4",
          "role": "",
          "tags": [
            "q4"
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
          "groupId": "grp-learn",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "learn-0": {
          "shape": "pill",
          "name": "Kubernetes cert",
          "ip": "Study 4 hours a week",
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
          "groupId": "grp-learn",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "learn-1": {
          "shape": "pill",
          "name": "Blog the build",
          "ip": "One post a month",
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
          "groupId": "grp-learn",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "learn-2": {
          "shape": "pill",
          "name": "Teach a workshop",
          "ip": "Local maker space",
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
          "groupId": "grp-learn",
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
            "id": "edge-roadmap-3",
            "from": "root",
            "to": "net",
            "width": 7,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "Budget 300",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-4",
            "from": "net",
            "to": "net-0",
            "width": 3.5,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-5",
            "from": "net",
            "to": "net-1",
            "width": 3.5,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "done in Jan",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-6",
            "from": "net",
            "to": "net-2",
            "width": 3.5,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-7",
            "from": "net",
            "to": "net-3",
            "width": 3.5,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "maybe",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-8",
            "from": "root",
            "to": "storage",
            "width": 7,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "Budget 600",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-9",
            "from": "storage",
            "to": "storage-0",
            "width": 3.5,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "600",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-10",
            "from": "storage",
            "to": "storage-1",
            "width": 3.5,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-11",
            "from": "storage",
            "to": "storage-2",
            "width": 3.5,
            "color": "#f97316",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-12",
            "from": "root",
            "to": "compute",
            "width": 7,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "Budget 900",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-13",
            "from": "compute",
            "to": "compute-0",
            "width": 3.5,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-14",
            "from": "compute",
            "to": "compute-1",
            "width": 3.5,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "900",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-15",
            "from": "compute",
            "to": "compute-2",
            "width": 3.5,
            "color": "#22c55e",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "maybe",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-16",
            "from": "root",
            "to": "security",
            "width": 7,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "Top priority",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-17",
            "from": "security",
            "to": "security-0",
            "width": 3.5,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "first",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-18",
            "from": "security",
            "to": "security-1",
            "width": 3.5,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-19",
            "from": "security",
            "to": "security-2",
            "width": 3.5,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-20",
            "from": "security",
            "to": "security-3",
            "width": 3.5,
            "color": "#ef4444",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-21",
            "from": "root",
            "to": "auto",
            "width": 7,
            "color": "#a855f7",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "Saves time",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-22",
            "from": "auto",
            "to": "auto-0",
            "width": 3.5,
            "color": "#a855f7",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-23",
            "from": "auto",
            "to": "auto-1",
            "width": 3.5,
            "color": "#a855f7",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-24",
            "from": "auto",
            "to": "auto-2",
            "width": 3.5,
            "color": "#a855f7",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-25",
            "from": "root",
            "to": "learn",
            "width": 7,
            "color": "#eab308",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "Free",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-26",
            "from": "learn",
            "to": "learn-0",
            "width": 3.5,
            "color": "#eab308",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-27",
            "from": "learn",
            "to": "learn-1",
            "width": 3.5,
            "color": "#eab308",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-roadmap-28",
            "from": "learn",
            "to": "learn-2",
            "width": 3.5,
            "color": "#eab308",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "curved",
            "label": "spring",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "root": {
          "x": 1972,
          "y": 1321
        },
        "net": {
          "x": 1227,
          "y": 1321
        },
        "net-0": {
          "x": 868,
          "y": 1675
        },
        "net-1": {
          "x": 688,
          "y": 1457
        },
        "net-2": {
          "x": 688,
          "y": 1185
        },
        "net-3": {
          "x": 868,
          "y": 967
        },
        "storage": {
          "x": 1600,
          "y": 844
        },
        "storage-0": {
          "x": 1089,
          "y": 654
        },
        "storage-1": {
          "x": 1310,
          "y": 463
        },
        "storage-2": {
          "x": 1641,
          "y": 395
        },
        "compute": {
          "x": 2345,
          "y": 844
        },
        "compute-0": {
          "x": 2304,
          "y": 395
        },
        "compute-1": {
          "x": 2635,
          "y": 463
        },
        "compute-2": {
          "x": 2856,
          "y": 654
        },
        "security": {
          "x": 2718,
          "y": 1321
        },
        "security-0": {
          "x": 3077,
          "y": 967
        },
        "security-1": {
          "x": 3256,
          "y": 1185
        },
        "security-2": {
          "x": 3256,
          "y": 1457
        },
        "security-3": {
          "x": 3077,
          "y": 1675
        },
        "auto": {
          "x": 2345,
          "y": 1797
        },
        "auto-0": {
          "x": 2856,
          "y": 1988
        },
        "auto-1": {
          "x": 2635,
          "y": 2178
        },
        "auto-2": {
          "x": 2304,
          "y": 2247
        },
        "learn": {
          "x": 1600,
          "y": 1797
        },
        "learn-0": {
          "x": 1641,
          "y": 2247
        },
        "learn-1": {
          "x": 1310,
          "y": 2178
        },
        "learn-2": {
          "x": 1089,
          "y": 1988
        }
      },
      "sizes": {
        "root": 136,
        "net": 71,
        "net-0": 49,
        "net-1": 49,
        "net-2": 49,
        "net-3": 49,
        "storage": 71,
        "storage-0": 49,
        "storage-1": 49,
        "storage-2": 49,
        "compute": 71,
        "compute-0": 49,
        "compute-1": 49,
        "compute-2": 49,
        "security": 71,
        "security-0": 49,
        "security-1": 49,
        "security-2": 49,
        "security-3": 49,
        "auto": 71,
        "auto-0": 49,
        "auto-1": 49,
        "auto-2": 49,
        "learn": 71,
        "learn-0": 49,
        "learn-1": 49,
        "learn-2": 49
      },
      "styles": {
        "root": {
          "all": {
            "titleSize": 41,
            "subSize": 23,
            "circleColor": "#0f172a",
            "circleBorder": "#e2e8f0"
          }
        },
        "net": {
          "all": {
            "titleSize": 33,
            "subSize": 20,
            "circleColor": "#1b3563",
            "circleBorder": "#3b82f6",
            "titleColor": "#3b82f6"
          }
        },
        "net-0": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#3b82f6",
            "subColor": "#94a3b8"
          }
        },
        "net-1": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#3b82f6",
            "subColor": "#94a3b8"
          }
        },
        "net-2": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#3b82f6",
            "subColor": "#94a3b8"
          }
        },
        "net-3": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#3b82f6",
            "subColor": "#94a3b8"
          }
        },
        "storage": {
          "all": {
            "titleSize": 33,
            "subSize": 20,
            "circleColor": "#513124",
            "circleBorder": "#f97316",
            "titleColor": "#f97316"
          }
        },
        "storage-0": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#f97316",
            "subColor": "#94a3b8"
          }
        },
        "storage-1": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#f97316",
            "subColor": "#94a3b8"
          }
        },
        "storage-2": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#f97316",
            "subColor": "#94a3b8"
          }
        },
        "compute": {
          "all": {
            "titleSize": 33,
            "subSize": 20,
            "circleColor": "#144839",
            "circleBorder": "#22c55e",
            "titleColor": "#22c55e"
          }
        },
        "compute-0": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#22c55e",
            "subColor": "#94a3b8"
          }
        },
        "compute-1": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#22c55e",
            "subColor": "#94a3b8"
          }
        },
        "compute-2": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#22c55e",
            "subColor": "#94a3b8"
          }
        },
        "security": {
          "all": {
            "titleSize": 33,
            "subSize": 20,
            "circleColor": "#4e2431",
            "circleBorder": "#ef4444",
            "titleColor": "#ef4444"
          }
        },
        "security-0": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#ef4444",
            "subColor": "#94a3b8"
          }
        },
        "security-1": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#ef4444",
            "subColor": "#94a3b8"
          }
        },
        "security-2": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#ef4444",
            "subColor": "#94a3b8"
          }
        },
        "security-3": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#ef4444",
            "subColor": "#94a3b8"
          }
        },
        "auto": {
          "all": {
            "titleSize": 33,
            "subSize": 20,
            "circleColor": "#3a2863",
            "circleBorder": "#a855f7",
            "titleColor": "#a855f7"
          }
        },
        "auto-0": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#a855f7",
            "subColor": "#94a3b8"
          }
        },
        "auto-1": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#a855f7",
            "subColor": "#94a3b8"
          }
        },
        "auto-2": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#a855f7",
            "subColor": "#94a3b8"
          }
        },
        "learn": {
          "all": {
            "titleSize": 33,
            "subSize": 20,
            "circleColor": "#4c4320",
            "circleBorder": "#eab308",
            "titleColor": "#eab308"
          }
        },
        "learn-0": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#eab308",
            "subColor": "#94a3b8"
          }
        },
        "learn-1": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#eab308",
            "subColor": "#94a3b8"
          }
        },
        "learn-2": {
          "all": {
            "titleSize": 25,
            "subSize": 22,
            "circleColor": "#111827",
            "circleBorder": "#eab308",
            "subColor": "#94a3b8"
          }
        }
      },
      "legend": {
        "#3b82f6": "Network",
        "#f97316": "Storage",
        "#22c55e": "Compute",
        "#ef4444": "Security",
        "#a855f7": "Automation",
        "#eab308": "Learning"
      },
      "rects": {
        "list": []
      },
      "texts": {
        "list": [
          {
            "id": "text-roadmap-1",
            "x": 150,
            "y": 232,
            "content": "Homelab Roadmap 2027",
            "fontSize": 60,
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
            "id": "text-roadmap-2",
            "x": 150,
            "y": 297,
            "content": "Brainstorm for next year. Each branch is a group, so it moves as one.",
            "fontSize": 26,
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
            "id": "text-roadmap-29",
            "x": 150,
            "y": 2110,
            "content": "Colours follow the branch. Line labels show the budget. Layers sort ideas into Ideas, Planned, Doing and Done.",
            "fontSize": 23,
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
            "id": "img-roadmap-30",
            "name": "Budget chart",
            "x": 3082,
            "y": 150.5,
            "width": 762,
            "height": 517,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMzgwIiB2aWV3Qm94PSIwIDAgNTYwIDM4MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIzNzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48dGV4dCB4PSIzMiIgeT0iNTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2YxZjVmOSI+QnVkZ2V0IDIwMjc8L3RleHQ+PHBhdGggZD0iTTE3MC4wIDEwMC4wIEExMTAgMTEwIDAgMCAxIDE3MC4wIDMyMC4wIiBmaWxsPSJub25lIiBzdHJva2U9IiMyMmM1NWUiIHN0cm9rZS13aWR0aD0iNDYiLz48cmVjdCB4PSIzMzAiIHk9IjExMCIgd2lkdGg9IjIyIiBoZWlnaHQ9IjIyIiByeD0iNCIgZmlsbD0iIzIyYzU1ZSIvPjx0ZXh0IHg9IjM2NCIgeT0iMTI4IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjIiIGZpbGw9IiNjYmQ1ZTEiPkNvbXB1dGUgIDkwMDwvdGV4dD48cGF0aCBkPSJNMTcwLjAgMzIwLjAgQTExMCAxMTAgMCAwIDEgNzQuNyAxNTUuMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZjk3MzE2IiBzdHJva2Utd2lkdGg9IjQ2Ii8+PHJlY3QgeD0iMzMwIiB5PSIxNTQiIHdpZHRoPSIyMiIgaGVpZ2h0PSIyMiIgcng9IjQiIGZpbGw9IiNmOTczMTYiLz48dGV4dCB4PSIzNjQiIHk9IjE3MiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjIyIiBmaWxsPSIjY2JkNWUxIj5TdG9yYWdlICA2MDA8L3RleHQ+PHBhdGggZD0iTTc0LjcgMTU1LjAgQTExMCAxMTAgMCAwIDEgMTcwLjAgMTAwLjAiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzNiODJmNiIgc3Ryb2tlLXdpZHRoPSI0NiIvPjxyZWN0IHg9IjMzMCIgeT0iMTk4IiB3aWR0aD0iMjIiIGhlaWdodD0iMjIiIHJ4PSI0IiBmaWxsPSIjM2I4MmY2Ii8+PHRleHQgeD0iMzY0IiB5PSIyMTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMiIgZmlsbD0iI2NiZDVlMSI+TmV0d29yayAgMzAwPC90ZXh0Pjwvc3ZnPg==",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "1,800 for the year. Learning and security tools are free or already paid for."
            ],
            "baseWidth": 762,
            "baseHeight": 517
          }
        ]
      },
      "pageState": {
        "title": "Homelab Roadmap 2027",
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
        "canvasGridEnabled": false,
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
          "layer1": "Ideas",
          "layer2": "Planned",
          "layer3": "Doing",
          "layer4": "Done"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "mindmap",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "none"
      },
      "k": 1.3613861386138615
    },
    {
      "id": "tab-mindmap-sprint",
      "name": "Q1 Sprint",
      "nodes": {
        "fiber1": {
          "shape": "pill",
          "name": "Buy OM4 fiber",
          "ip": "10G office run",
          "role": "",
          "tags": [
            "10g"
          ],
          "notes": [
            "<h3>Fiber order</h3><ul><li>OM4 LC to LC, 40 m</li><li>Two SFP+ SR optics</li><li>Pull string already in the conduit</li></ul>"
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
        "fiber2": {
          "shape": "pill",
          "name": "Pull through conduit",
          "ip": "10G office run",
          "role": "",
          "tags": [
            "10g"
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
        "fiber3": {
          "shape": "pill",
          "name": "Terminate and test",
          "ip": "10G office run",
          "role": "",
          "tags": [
            "10g"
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
        "vlan1": {
          "shape": "pill",
          "name": "New VLAN 35",
          "ip": "Camera VLAN",
          "role": "",
          "tags": [
            "camera"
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
        "vlan2": {
          "shape": "pill",
          "name": "Move 6 cameras",
          "ip": "Camera VLAN",
          "role": "",
          "tags": [
            "camera"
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
        "v6a": {
          "shape": "pill",
          "name": "Prefix delegation",
          "ip": "IPv6",
          "role": "",
          "tags": [
            "ipv6"
          ],
          "notes": [
            "Ask the ISP for a /56. Test on the guest VLAN first, then servers, then everything else."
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
        "v6b": {
          "shape": "pill",
          "name": "DNS AAAA records",
          "ip": "IPv6",
          "role": "",
          "tags": [
            "ipv6"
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
        "idea1": {
          "shape": "pill",
          "name": "LTE failover",
          "ip": "Parked until Q2",
          "role": "",
          "tags": [
            "parked"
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
        "idea2": {
          "shape": "pill",
          "name": "Guest captive portal",
          "ip": "Maybe never",
          "role": "",
          "tags": [
            "maybe"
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
        "done1": {
          "shape": "pill",
          "name": "Firewall backup",
          "ip": "Done in December",
          "role": "",
          "tags": [
            "done"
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
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-sprint-15",
            "from": "fiber1",
            "to": "fiber2",
            "width": 4.7,
            "color": "#64748b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "curved",
            "label": "then",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-sprint-16",
            "from": "fiber2",
            "to": "fiber3",
            "width": 4.7,
            "color": "#64748b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "curved",
            "label": "then",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-sprint-17",
            "from": "vlan1",
            "to": "vlan2",
            "width": 4.7,
            "color": "#64748b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "curved",
            "label": "before",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-sprint-18",
            "from": "v6a",
            "to": "v6b",
            "width": 4.7,
            "color": "#64748b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "curved",
            "label": "needs",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "fiber1": {
          "x": 1529,
          "y": 683
        },
        "fiber2": {
          "x": 1529,
          "y": 911
        },
        "fiber3": {
          "x": 1529,
          "y": 1139
        },
        "vlan1": {
          "x": 1529,
          "y": 1368
        },
        "vlan2": {
          "x": 1529,
          "y": 1596
        },
        "v6a": {
          "x": 1529,
          "y": 1824
        },
        "v6b": {
          "x": 1529,
          "y": 2052
        },
        "idea1": {
          "x": 586,
          "y": 683
        },
        "idea2": {
          "x": 586,
          "y": 911
        },
        "done1": {
          "x": 3414,
          "y": 683
        }
      },
      "sizes": {
        "fiber1": 79,
        "fiber2": 79,
        "fiber3": 79,
        "vlan1": 79,
        "vlan2": 79,
        "v6a": 79,
        "v6b": 79,
        "idea1": 79,
        "idea2": 79,
        "done1": 79
      },
      "styles": {
        "fiber1": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#1b3563",
            "circleBorder": "#3b82f6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "fiber2": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#1b3563",
            "circleBorder": "#3b82f6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "fiber3": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#1b3563",
            "circleBorder": "#3b82f6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "vlan1": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#10444d",
            "circleBorder": "#14b8a6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "vlan2": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#10444d",
            "circleBorder": "#14b8a6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "v6a": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#322a63",
            "circleBorder": "#8b5cf6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "v6b": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#322a63",
            "circleBorder": "#8b5cf6",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "idea1": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#343e52",
            "circleBorder": "#94a3b8",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "idea2": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#343e52",
            "circleBorder": "#94a3b8",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        },
        "done1": {
          "all": {
            "titleSize": 37,
            "subSize": 25,
            "circleColor": "#144839",
            "circleBorder": "#22c55e",
            "titleColor": "#f1f5f9",
            "subColor": "#94a3b8"
          }
        }
      },
      "legend": {
        "#3b82f6": "10G office run",
        "#14b8a6": "Camera VLAN",
        "#8b5cf6": "IPv6",
        "#64748b": "Depends on"
      },
      "rects": {
        "list": [
          {
            "id": "rect-sprint-3",
            "x": 150,
            "y": 384,
            "width": 872,
            "height": 1996,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.06,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-sprint-6",
            "x": 1093,
            "y": 384,
            "width": 872,
            "height": 1996,
            "color": "#3b82f6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.06,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-sprint-9",
            "x": 2035,
            "y": 384,
            "width": 872,
            "height": 1996,
            "color": "#f59e0b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.06,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-sprint-12",
            "x": 2978,
            "y": 384,
            "width": 872,
            "height": 1996,
            "color": "#22c55e",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.06,
            "borderWidth": 2,
            "notes": []
          }
        ]
      },
      "texts": {
        "list": [
          {
            "id": "text-sprint-1",
            "x": 150,
            "y": 213,
            "content": "Q1 Sprint Board: Network",
            "fontSize": 62,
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
            "id": "text-sprint-2",
            "x": 150,
            "y": 281,
            "content": "The Network branch broken into cards. Press play on the recording to watch the quarter go by.",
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
            "id": "text-sprint-4",
            "x": 184,
            "y": 449,
            "content": "Ideas",
            "fontSize": 42,
            "color": "#94a3b8",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-sprint-5",
            "x": 184,
            "y": 504,
            "content": "Parked ideas",
            "fontSize": 24,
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
            "id": "text-sprint-7",
            "x": 1126,
            "y": 449,
            "content": "To do",
            "fontSize": 42,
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
            "id": "text-sprint-8",
            "x": 1126,
            "y": 504,
            "content": "Planned this quarter",
            "fontSize": 24,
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
            "id": "text-sprint-10",
            "x": 2069,
            "y": 449,
            "content": "Doing",
            "fontSize": 42,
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
            "id": "text-sprint-11",
            "x": 2069,
            "y": 504,
            "content": "In progress",
            "fontSize": 24,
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
            "id": "text-sprint-13",
            "x": 3012,
            "y": 449,
            "content": "Done",
            "fontSize": 42,
            "color": "#22c55e",
            "fontWeight": "bold",
            "fontStyle": "normal",
            "textAlign": "start",
            "textDecoration": "none",
            "bgColor": "#000000",
            "bgEnabled": false,
            "opacity": 1
          },
          {
            "id": "text-sprint-14",
            "x": 3012,
            "y": 504,
            "content": "Finished",
            "fontSize": 24,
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
            "id": "text-sprint-20",
            "x": 1135,
            "y": 2594,
            "content": "Week 1: buy fiber, start the camera VLAN\nWeek 3: fiber pulled, VLAN 35 live\nWeek 6: cameras moved, IPv6 testing on guest\nWeek 10: everything except AAAA records is done",
            "fontSize": 28,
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
            "id": "img-sprint-19",
            "name": "Whiteboard sketch",
            "x": 150,
            "y": 2483.5,
            "width": 872,
            "height": 563,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI2MjAiIGhlaWdodD0iNDAwIiB2aWV3Qm94PSIwIDAgNjIwIDQwMCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjYxNiIgaGVpZ2h0PSIzOTYiIHJ4PSIxOCIgZmlsbD0iI2Y4ZmFmYyIgc3Ryb2tlPSIjY2JkNWUxIiBzdHJva2Utd2lkdGg9IjMiLz48dGV4dCB4PSIzMCIgeT0iNTIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iIzBmMTcyYSI+T2ZmaWNlIHJ1biBza2V0Y2g8L3RleHQ+PHBhdGggZD0iTTEwMCAxMjUgTDMwMCAxMjUiIHN0cm9rZT0iIzI1NjNlYiIgc3Ryb2tlLXdpZHRoPSI0IiBzdHJva2UtZGFzaGFycmF5PSIxMCA4IiBmaWxsPSJub25lIi8+PHBhdGggZD0iTTMwMCAxMjUgTDUwMCAxMjUiIHN0cm9rZT0iIzI1NjNlYiIgc3Ryb2tlLXdpZHRoPSI0IiBzdHJva2UtZGFzaGFycmF5PSIxMCA4IiBmaWxsPSJub25lIi8+PHBhdGggZD0iTTMwMCAxMjUgTDMwMCAyODUiIHN0cm9rZT0iIzI1NjNlYiIgc3Ryb2tlLXdpZHRoPSI0IiBzdHJva2UtZGFzaGFycmF5PSIxMCA4IiBmaWxsPSJub25lIi8+PHJlY3QgeD0iNDAiIHk9IjEwMCIgd2lkdGg9IjEyMCIgaGVpZ2h0PSI1MCIgcng9IjEwIiBmaWxsPSIjYmZkYmZlIiBzdHJva2U9IiMwZjE3MmEiIHN0cm9rZS13aWR0aD0iMiIvPjx0ZXh0IHg9IjEwMCIgeT0iMTMyIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMTgiIGZpbGw9IiMwZjE3MmEiIHRleHQtYW5jaG9yPSJtaWRkbGUiPlJhY2s8L3RleHQ+PHJlY3QgeD0iMjQwIiB5PSIxMDAiIHdpZHRoPSIxMjAiIGhlaWdodD0iNTAiIHJ4PSIxMCIgZmlsbD0iI2ZkZTY4YSIgc3Ryb2tlPSIjMGYxNzJhIiBzdHJva2Utd2lkdGg9IjIiLz48dGV4dCB4PSIzMDAiIHk9IjEzMiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjE4IiBmaWxsPSIjMGYxNzJhIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIj5IYWxsd2F5PC90ZXh0PjxyZWN0IHg9IjQ0MCIgeT0iMTAwIiB3aWR0aD0iMTIwIiBoZWlnaHQ9IjUwIiByeD0iMTAiIGZpbGw9IiNiYmY3ZDAiIHN0cm9rZT0iIzBmMTcyYSIgc3Ryb2tlLXdpZHRoPSIyIi8+PHRleHQgeD0iNTAwIiB5PSIxMzIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIxOCIgZmlsbD0iIzBmMTcyYSIgdGV4dC1hbmNob3I9Im1pZGRsZSI+T2ZmaWNlPC90ZXh0PjxyZWN0IHg9IjI0MCIgeT0iMjYwIiB3aWR0aD0iMTIwIiBoZWlnaHQ9IjUwIiByeD0iMTAiIGZpbGw9IiNmZGU2OGEiIHN0cm9rZT0iIzBmMTcyYSIgc3Ryb2tlLXdpZHRoPSIyIi8+PHRleHQgeD0iMzAwIiB5PSIyOTIiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIxOCIgZmlsbD0iIzBmMTcyYSIgdGV4dC1hbmNob3I9Im1pZGRsZSI+Q29uZHVpdDwvdGV4dD48L3N2Zz4=",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "Photo of the whiteboard, redrawn. The conduit runs under the hallway floor."
            ],
            "baseWidth": 872,
            "baseHeight": 563
          }
        ]
      },
      "pageState": {
        "title": "Homelab Roadmap 2027",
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
        "canvasGridEnabled": false,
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
        "canvasHeight": 3200,
        "layerNames": {
          "layer1": "Ideas",
          "layer2": "Planned",
          "layer3": "Doing",
          "layer4": "Done"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "mindmap",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "none"
      },
      "k": 1.4068441064638784
    }
  ],
  "currentTabIndex": 0,
  "encryptedSections": {
    "How to read this map": {
      "encrypted": false,
      "data": "<h3>How to read this map</h3><ul><li>Each branch is a group, so dragging the branch moves its ideas with it</li><li>Line labels on the main branches show the budget</li><li>Layers sort ideas by status: Ideas, Planned, Doing and Done. Hide a layer to focus</li><li>The Q1 Sprint tab turns the Network branch into cards</li></ul>"
    },
    "Decisions": {
      "encrypted": false,
      "data": "<h3>Decisions so far</h3><table><thead><tr><th>Date</th><th>Decision</th></tr></thead><tbody><tr><td>11-30-26</td><td>Ceph only if the mini PC cluster gets three nodes</td></tr><tr><td>11-14-26</td><td>Authentik over Keycloak, easier to run</td></tr><tr><td>10-28-26</td><td>No GPU box unless used cards drop under 400</td></tr></tbody></table>"
    },
    "Vendor quotes": {
      "encrypted": true,
      "data": "ENCRYPTED:{\"v\":2,\"kdf\":\"PBKDF2-SHA256\",\"iter\":600000,\"salt\":\"8ObuR2Ke1Jo5U36lCLNnuQ==\",\"iv\":\"N9KA5i0Jv9Ui9byI\",\"ct\":\"gUlpwa6XA6OkMQUS2MQ3s7C8lJIeCc4a/DdEXk2e8ILCLwnnbaEootFjyvNBmC9B7jLHJpLQdsHEiB7mCaMTfNb2a1VPLIeiogibFLwtYvViq4ZSnFhh81u9Swl9iQ3FkeFX8ekuryYrcXlzh47dQ+k8V7cXtw1nytqrVgDChgU3y49Ud2dZNiQU7A6QlobKVB1qKQrRg9T9AT/qVwQxWojtI/fmXOImPtgp+07DDGGv9IBMLeiOFAAlT5QEdXorJQdDD5pJBrA+GjjwVB1WJ1gI1dIXAJrIxIJLrIwntBzzK6EhcDs7ojm5ZU7O3mD7sjlYsodAZ0O7PUTq6XhgoKPYOKpLwYoIOu6jU0A5aBXR5VMjEsXhxYB5uXxWSHq94V+kNqIMaSg+l1dIDleGVpFTof73DZxbhXwu2Xzzrus6yMGvf2PobQvTvDVaqBA8K2y5l8r5hwAkMCI5x2+u0NNEjTBl6v4kjbnMQCJizo/+3jf+1FywDEVkZmGVSk60vIkXBf7WYzYYhc0+iec3VNmQbGNaq28oL/eVunez2yuWo7ZyVhMIExnC2q9nRFszftA=\"}"
    }
  },
  "auditLog": [
    {
      "timestamp": 1796682887771,
      "type": "export",
      "description": "Exported CSV: homelab-roadmap-2027.csv",
      "details": {},
      "tab": "Roadmap"
    }
  ],
  "savedStyleSets": [],
  "recordings": [
    {
      "id": "rec-sprint-board",
      "name": "Q1 sprint, week by week",
      "created": "2026-12-07T12:00:00.000Z",
      "duration": 7700,
      "frames": [
        {
          "time": 0,
          "positions": {
            "fiber1": {
              "x": 1529,
              "y": 683
            },
            "vlan1": {
              "x": 1529,
              "y": 1368
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 100,
          "positions": {
            "fiber1": {
              "x": 1529,
              "y": 683
            },
            "vlan1": {
              "x": 1529,
              "y": 1368
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 200,
          "positions": {
            "fiber1": {
              "x": 1529,
              "y": 683
            },
            "vlan1": {
              "x": 1529,
              "y": 1368
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 300,
          "positions": {
            "fiber1": {
              "x": 1529,
              "y": 683
            },
            "vlan1": {
              "x": 1529,
              "y": 1368
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 400,
          "positions": {
            "fiber1": {
              "x": 1552,
              "y": 683
            },
            "vlan1": {
              "x": 1552,
              "y": 1357
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 500,
          "positions": {
            "fiber1": {
              "x": 1622,
              "y": 683
            },
            "vlan1": {
              "x": 1622,
              "y": 1323
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 600,
          "positions": {
            "fiber1": {
              "x": 1738,
              "y": 683
            },
            "vlan1": {
              "x": 1738,
              "y": 1266
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 700,
          "positions": {
            "fiber1": {
              "x": 1901,
              "y": 683
            },
            "vlan1": {
              "x": 1901,
              "y": 1187
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 800,
          "positions": {
            "fiber1": {
              "x": 2099,
              "y": 683
            },
            "vlan1": {
              "x": 2099,
              "y": 1092
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 900,
          "positions": {
            "fiber1": {
              "x": 2262,
              "y": 683
            },
            "vlan1": {
              "x": 2262,
              "y": 1013
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1000,
          "positions": {
            "fiber1": {
              "x": 2378,
              "y": 683
            },
            "vlan1": {
              "x": 2378,
              "y": 956
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1100,
          "positions": {
            "fiber1": {
              "x": 2448,
              "y": 683
            },
            "vlan1": {
              "x": 2448,
              "y": 922
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1200,
          "positions": {
            "fiber1": {
              "x": 2471,
              "y": 683
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1300,
          "positions": {
            "fiber1": {
              "x": 2471,
              "y": 683
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1400,
          "positions": {
            "fiber1": {
              "x": 2471,
              "y": 683
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1500,
          "positions": {
            "fiber1": {
              "x": 2471,
              "y": 683
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1529,
              "y": 911
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1600,
          "positions": {
            "fiber1": {
              "x": 2494,
              "y": 689
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1552,
              "y": 905
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1700,
          "positions": {
            "fiber1": {
              "x": 2564,
              "y": 706
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1622,
              "y": 888
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1800,
          "positions": {
            "fiber1": {
              "x": 2681,
              "y": 734
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1738,
              "y": 860
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 1900,
          "positions": {
            "fiber1": {
              "x": 2844,
              "y": 773
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 1901,
              "y": 821
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2000,
          "positions": {
            "fiber1": {
              "x": 3041,
              "y": 821
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2099,
              "y": 773
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2100,
          "positions": {
            "fiber1": {
              "x": 3204,
              "y": 860
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2262,
              "y": 734
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2200,
          "positions": {
            "fiber1": {
              "x": 3321,
              "y": 888
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2378,
              "y": 706
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2300,
          "positions": {
            "fiber1": {
              "x": 3391,
              "y": 905
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2448,
              "y": 689
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2400,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2471,
              "y": 683
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2500,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2471,
              "y": 683
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2600,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2471,
              "y": 683
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2700,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2471,
              "y": 911
            },
            "fiber2": {
              "x": 2471,
              "y": 683
            },
            "vlan2": {
              "x": 1529,
              "y": 1596
            },
            "fiber3": {
              "x": 1529,
              "y": 1139
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2800,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2494,
              "y": 917
            },
            "fiber2": {
              "x": 2494,
              "y": 700
            },
            "vlan2": {
              "x": 1552,
              "y": 1579
            },
            "fiber3": {
              "x": 1552,
              "y": 1128
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 2900,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2564,
              "y": 934
            },
            "fiber2": {
              "x": 2564,
              "y": 751
            },
            "vlan2": {
              "x": 1622,
              "y": 1528
            },
            "fiber3": {
              "x": 1622,
              "y": 1094
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3000,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2681,
              "y": 962
            },
            "fiber2": {
              "x": 2681,
              "y": 835
            },
            "vlan2": {
              "x": 1738,
              "y": 1444
            },
            "fiber3": {
              "x": 1738,
              "y": 1038
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3100,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 2844,
              "y": 1001
            },
            "fiber2": {
              "x": 2844,
              "y": 954
            },
            "vlan2": {
              "x": 1901,
              "y": 1325
            },
            "fiber3": {
              "x": 1901,
              "y": 959
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3200,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3041,
              "y": 1049
            },
            "fiber2": {
              "x": 3041,
              "y": 1097
            },
            "vlan2": {
              "x": 2099,
              "y": 1182
            },
            "fiber3": {
              "x": 2099,
              "y": 863
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3300,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3204,
              "y": 1088
            },
            "fiber2": {
              "x": 3204,
              "y": 1216
            },
            "vlan2": {
              "x": 2262,
              "y": 1063
            },
            "fiber3": {
              "x": 2262,
              "y": 784
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3400,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3321,
              "y": 1116
            },
            "fiber2": {
              "x": 3321,
              "y": 1300
            },
            "vlan2": {
              "x": 2378,
              "y": 979
            },
            "fiber3": {
              "x": 2378,
              "y": 728
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3500,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3391,
              "y": 1133
            },
            "fiber2": {
              "x": 3391,
              "y": 1351
            },
            "vlan2": {
              "x": 2448,
              "y": 928
            },
            "fiber3": {
              "x": 2448,
              "y": 694
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3600,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2471,
              "y": 911
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3700,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2471,
              "y": 911
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3800,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2471,
              "y": 911
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 3900,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2471,
              "y": 911
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1529,
              "y": 1824
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4000,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2494,
              "y": 928
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1552,
              "y": 1801
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4100,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2564,
              "y": 979
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1622,
              "y": 1734
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4200,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2681,
              "y": 1063
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1738,
              "y": 1621
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4300,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 2844,
              "y": 1182
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 1901,
              "y": 1463
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4400,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3041,
              "y": 1325
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2099,
              "y": 1272
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4500,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3204,
              "y": 1444
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2262,
              "y": 1114
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4600,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3321,
              "y": 1528
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2378,
              "y": 1001
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4700,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3391,
              "y": 1579
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2448,
              "y": 934
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4800,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2471,
              "y": 911
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 4900,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2471,
              "y": 911
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5000,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2471,
              "y": 911
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5100,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2471,
              "y": 683
            },
            "v6a": {
              "x": 2471,
              "y": 911
            },
            "v6b": {
              "x": 1529,
              "y": 2052
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5200,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2494,
              "y": 711
            },
            "v6a": {
              "x": 2494,
              "y": 939
            },
            "v6b": {
              "x": 1552,
              "y": 2018
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5300,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2564,
              "y": 796
            },
            "v6a": {
              "x": 2564,
              "y": 1024
            },
            "v6b": {
              "x": 1622,
              "y": 1917
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5400,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2681,
              "y": 937
            },
            "v6a": {
              "x": 2681,
              "y": 1165
            },
            "v6b": {
              "x": 1738,
              "y": 1748
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5500,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 2844,
              "y": 1134
            },
            "v6a": {
              "x": 2844,
              "y": 1362
            },
            "v6b": {
              "x": 1901,
              "y": 1511
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5600,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3041,
              "y": 1373
            },
            "v6a": {
              "x": 3041,
              "y": 1601
            },
            "v6b": {
              "x": 2099,
              "y": 1224
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5700,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3204,
              "y": 1570
            },
            "v6a": {
              "x": 3204,
              "y": 1798
            },
            "v6b": {
              "x": 2262,
              "y": 987
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5800,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3321,
              "y": 1711
            },
            "v6a": {
              "x": 3321,
              "y": 1939
            },
            "v6b": {
              "x": 2378,
              "y": 818
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 5900,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3391,
              "y": 1796
            },
            "v6a": {
              "x": 3391,
              "y": 2024
            },
            "v6b": {
              "x": 2448,
              "y": 717
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6000,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6100,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6200,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6300,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6400,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6500,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6600,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6700,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6800,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 6900,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7000,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7100,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7200,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7300,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7400,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7500,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7600,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
            }
          },
          "waypoints": {},
          "rects": [],
          "texts": []
        },
        {
          "time": 7700,
          "positions": {
            "fiber1": {
              "x": 3414,
              "y": 911
            },
            "vlan1": {
              "x": 3414,
              "y": 1139
            },
            "fiber2": {
              "x": 3414,
              "y": 1368
            },
            "vlan2": {
              "x": 3414,
              "y": 1596
            },
            "fiber3": {
              "x": 3414,
              "y": 1824
            },
            "v6a": {
              "x": 3414,
              "y": 2052
            },
            "v6b": {
              "x": 2471,
              "y": 683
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

# Homelab Roadmap 2027

> Exported from The One File on 2026-12-07T22:34:47.777Z

## Legend

- #3b82f6: Network
- #f97316: Storage
- #22c55e: Compute
- #ef4444: Security
- #a855f7: Automation
- #eab308: Learning

## Layers

- layer1: Ideas
- layer2: Planned
- layer3: Doing
- layer4: Done

## Ideas

### root
- **Name:** Homelab 2027
- **Description:** Quieter, safer, cheaper to run
- **Role:** 
- **Shape:** circle
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1972, 1321
- **Size:** 136
- **Notes:**
  - <h3>Goals</h3><ol><li>Under 150 W idle for the whole rack</li><li>Every service behind SSO</li><li>Tested restores every quarter</li></ol><p><b>Budget:</b> 1,800 for the year.</p>
- **Styles:** `{"all":{"titleSize":41,"subSize":23,"circleColor":"#0f172a","circleBorder":"#e2e8f0"}}`

### net
- **Name:** Network
- **Description:** Q1
- **Role:** 
- **Shape:** rounded-square
- **Tags:** q1
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-net
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1227, 1321
- **Size:** 71
- **Styles:** `{"all":{"titleSize":33,"subSize":20,"circleColor":"#1b3563","circleBorder":"#3b82f6","titleColor":"#3b82f6"}}`

### net-0
- **Name:** 10G to the office
- **Description:** Q1, fiber run
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** grp-net
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 868, 1675
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#3b82f6","subColor":"#94a3b8"}}`

### net-1
- **Name:** Split IoT VLAN
- **Description:** Cameras on their own
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer4
- **Locked:** false
- **Group ID:** grp-net
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 688, 1457
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#3b82f6","subColor":"#94a3b8"}}`

### net-2
- **Name:** IPv6 everywhere
- **Description:** Prefix delegation
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** grp-net
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 688, 1185
- **Size:** 49
- **Notes:**
  - <ul><li>Ask ISP for a /56</li><li>One /64 per VLAN</li><li>Firewall rules first</li></ul>
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#3b82f6","subColor":"#94a3b8"}}`

### net-3
- **Name:** Second WAN
- **Description:** LTE failover
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-net
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 868, 967
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#3b82f6","subColor":"#94a3b8"}}`

### storage
- **Name:** Storage
- **Description:** Q2
- **Role:** 
- **Shape:** rounded-square
- **Tags:** q2
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-storage
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1600, 844
- **Size:** 71
- **Styles:** `{"all":{"titleSize":33,"subSize":20,"circleColor":"#513124","circleBorder":"#f97316","titleColor":"#f97316"}}`

### storage-0
- **Name:** Replace 4 TB disks
- **Description:** Move to 3 x 16 TB
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** grp-storage
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1089, 654
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#f97316","subColor":"#94a3b8"}}`

### storage-1
- **Name:** Offsite copy
- **Description:** Friend's house, encrypted
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** grp-storage
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1310, 463
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#f97316","subColor":"#94a3b8"}}`

### storage-2
- **Name:** Restore drills
- **Description:** Every quarter
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer4
- **Locked:** false
- **Group ID:** grp-storage
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1641, 395
- **Size:** 49
- **Notes:**
  - <h3>Restore drill</h3><ol><li>Pick a random VM</li><li>Restore to a scratch host</li><li>Time it and write it down</li></ol>
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#f97316","subColor":"#94a3b8"}}`

### compute
- **Name:** Compute
- **Description:** Q2 to Q3
- **Role:** 
- **Shape:** rounded-square
- **Tags:** q3
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-compute
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2345, 844
- **Size:** 71
- **Styles:** `{"all":{"titleSize":33,"subSize":20,"circleColor":"#144839","circleBorder":"#22c55e","titleColor":"#22c55e"}}`

### compute-0
- **Name:** Retire old tower
- **Description:** Saves about 60 W
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer4
- **Locked:** false
- **Group ID:** grp-compute
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2304, 395
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#22c55e","subColor":"#94a3b8"}}`

### compute-1
- **Name:** Three node mini PC cluster
- **Description:** Proxmox with Ceph
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** grp-compute
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2635, 463
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#22c55e","subColor":"#94a3b8"}}`

### compute-2
- **Name:** GPU box
- **Description:** Only if prices drop
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-compute
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2856, 654
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#22c55e","subColor":"#94a3b8"}}`

### security
- **Name:** Security
- **Description:** All year
- **Role:** 
- **Shape:** rounded-square
- **Tags:** ongoing
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-security
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2718, 1321
- **Size:** 71
- **Styles:** `{"all":{"titleSize":33,"subSize":20,"circleColor":"#4e2431","circleBorder":"#ef4444","titleColor":"#ef4444"}}`

### security-0
- **Name:** Single sign on
- **Description:** Authentik in front of everything
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** grp-security
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3077, 967
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#ef4444","subColor":"#94a3b8"}}`

### security-1
- **Name:** Hardware keys
- **Description:** Two per person
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer4
- **Locked:** false
- **Group ID:** grp-security
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3256, 1185
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#ef4444","subColor":"#94a3b8"}}`

### security-2
- **Name:** Vulnerability scans
- **Description:** Monthly, report to Notes
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** grp-security
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3256, 1457
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#ef4444","subColor":"#94a3b8"}}`

### security-3
- **Name:** Secrets manager
- **Description:** Move API keys out of compose files
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-security
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3077, 1675
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#ef4444","subColor":"#94a3b8"}}`

### auto
- **Name:** Automation
- **Description:** Q3
- **Role:** 
- **Shape:** rounded-square
- **Tags:** q3
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-auto
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2345, 1797
- **Size:** 71
- **Styles:** `{"all":{"titleSize":33,"subSize":20,"circleColor":"#3a2863","circleBorder":"#a855f7","titleColor":"#a855f7"}}`

### auto-0
- **Name:** Infrastructure as code
- **Description:** Terraform and Ansible
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** grp-auto
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2856, 1988
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#a855f7","subColor":"#94a3b8"}}`

### auto-1
- **Name:** Auto updates
- **Description:** Staged, canary first
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-auto
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2635, 2178
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#a855f7","subColor":"#94a3b8"}}`

### auto-2
- **Name:** Status page
- **Description:** Public, read only
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** grp-auto
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2304, 2247
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#a855f7","subColor":"#94a3b8"}}`

### learn
- **Name:** Learning
- **Description:** Q4
- **Role:** 
- **Shape:** rounded-square
- **Tags:** q4
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-learn
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1600, 1797
- **Size:** 71
- **Styles:** `{"all":{"titleSize":33,"subSize":20,"circleColor":"#4c4320","circleBorder":"#eab308","titleColor":"#eab308"}}`

### learn-0
- **Name:** Kubernetes cert
- **Description:** Study 4 hours a week
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** grp-learn
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1641, 2247
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#eab308","subColor":"#94a3b8"}}`

### learn-1
- **Name:** Blog the build
- **Description:** One post a month
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** grp-learn
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1310, 2178
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#eab308","subColor":"#94a3b8"}}`

### learn-2
- **Name:** Teach a workshop
- **Description:** Local maker space
- **Role:** 
- **Shape:** pill
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-learn
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1089, 1988
- **Size:** 49
- **Styles:** `{"all":{"titleSize":25,"subSize":22,"circleColor":"#111827","circleBorder":"#eab308","subColor":"#94a3b8"}}`

## Links

- root --> net
  - **ID:** edge-roadmap-3
  - **Label:** Budget 300
  - **Color:** #3b82f6
  - **Width:** 7
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- net --> net-0
  - **ID:** edge-roadmap-4
  - **Label:** 
  - **Color:** #3b82f6
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- net --> net-1
  - **ID:** edge-roadmap-5
  - **Label:** done in Jan
  - **Color:** #3b82f6
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- net --> net-2
  - **ID:** edge-roadmap-6
  - **Label:** 
  - **Color:** #3b82f6
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- net --> net-3
  - **ID:** edge-roadmap-7
  - **Label:** maybe
  - **Color:** #3b82f6
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- root --> storage
  - **ID:** edge-roadmap-8
  - **Label:** Budget 600
  - **Color:** #f97316
  - **Width:** 7
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- storage --> storage-0
  - **ID:** edge-roadmap-9
  - **Label:** 600
  - **Color:** #f97316
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- storage --> storage-1
  - **ID:** edge-roadmap-10
  - **Label:** 
  - **Color:** #f97316
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- storage --> storage-2
  - **ID:** edge-roadmap-11
  - **Label:** 
  - **Color:** #f97316
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- root --> compute
  - **ID:** edge-roadmap-12
  - **Label:** Budget 900
  - **Color:** #22c55e
  - **Width:** 7
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- compute --> compute-0
  - **ID:** edge-roadmap-13
  - **Label:** 
  - **Color:** #22c55e
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- compute --> compute-1
  - **ID:** edge-roadmap-14
  - **Label:** 900
  - **Color:** #22c55e
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- compute --> compute-2
  - **ID:** edge-roadmap-15
  - **Label:** maybe
  - **Color:** #22c55e
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- root --> security
  - **ID:** edge-roadmap-16
  - **Label:** Top priority
  - **Color:** #ef4444
  - **Width:** 7
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- security --> security-0
  - **ID:** edge-roadmap-17
  - **Label:** first
  - **Color:** #ef4444
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- security --> security-1
  - **ID:** edge-roadmap-18
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- security --> security-2
  - **ID:** edge-roadmap-19
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- security --> security-3
  - **ID:** edge-roadmap-20
  - **Label:** 
  - **Color:** #ef4444
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- root --> auto
  - **ID:** edge-roadmap-21
  - **Label:** Saves time
  - **Color:** #a855f7
  - **Width:** 7
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- auto --> auto-0
  - **ID:** edge-roadmap-22
  - **Label:** 
  - **Color:** #a855f7
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- auto --> auto-1
  - **ID:** edge-roadmap-23
  - **Label:** 
  - **Color:** #a855f7
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- auto --> auto-2
  - **ID:** edge-roadmap-24
  - **Label:** 
  - **Color:** #a855f7
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- root --> learn
  - **ID:** edge-roadmap-25
  - **Label:** Free
  - **Color:** #eab308
  - **Width:** 7
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- learn --> learn-0
  - **ID:** edge-roadmap-26
  - **Label:** 
  - **Color:** #eab308
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- learn --> learn-1
  - **ID:** edge-roadmap-27
  - **Label:** 
  - **Color:** #eab308
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

- learn --> learn-2
  - **ID:** edge-roadmap-28
  - **Label:** spring
  - **Color:** #eab308
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** curved
  - **Type:** main
  - **Line Style:** solid

## Zones

_No zones_

## Text Labels

### text-roadmap-1
- **Position:** 150, 232
- **Content:** Homelab Roadmap 2027
- **Font Size:** 60
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-roadmap-2
- **Position:** 150, 297
- **Content:** Brainstorm for next year. Each branch is a group, so it moves as one.
- **Font Size:** 26
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-roadmap-29
- **Position:** 150, 2110
- **Content:** Colours follow the branch. Line labels show the budget. Layers sort ideas into Ideas, Planned, Doing and Done.
- **Font Size:** 23
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

## Images

### img-roadmap-30
- **Position:** 3082, 150.5
- **Size:** 762 x 517
- **Name:** Budget chart
- **Opacity:** 1
- **Border:** none
- **Shadow:** none
- **Source:** data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI1NjAiIGhlaWdodD0iMzgwIiB2aWV3Qm94PSIwIDAgNTYwIDM4MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjU1NiIgaGVpZ2h0PSIzNzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48dGV4dCB4PSIzMiIgeT0iNTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2YxZjVmOSI+QnVkZ2V0IDIwMjc8L3RleHQ+PHBhdGggZD0iTTE3MC4wIDEwMC4wIEExMTAgMTEwIDAgMCAxIDE3MC4wIDMyMC4wIiBmaWxsPSJub25lIiBzdHJva2U9IiMyMmM1NWUiIHN0cm9rZS13aWR0aD0iNDYiLz48cmVjdCB4PSIzMzAiIHk9IjExMCIgd2lkdGg9IjIyIiBoZWlnaHQ9IjIyIiByeD0iNCIgZmlsbD0iIzIyYzU1ZSIvPjx0ZXh0IHg9IjM2NCIgeT0iMTI4IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjIiIGZpbGw9IiNjYmQ1ZTEiPkNvbXB1dGUgIDkwMDwvdGV4dD48cGF0aCBkPSJNMTcwLjAgMzIwLjAgQTExMCAxMTAgMCAwIDEgNzQuNyAxNTUuMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZjk3MzE2IiBzdHJva2Utd2lkdGg9IjQ2Ii8+PHJlY3QgeD0iMzMwIiB5PSIxNTQiIHdpZHRoPSIyMiIgaGVpZ2h0PSIyMiIgcng9IjQiIGZpbGw9IiNmOTczMTYiLz48dGV4dCB4PSIzNjQiIHk9IjE3MiIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjIyIiBmaWxsPSIjY2JkNWUxIj5TdG9yYWdlICA2MDA8L3RleHQ+PHBhdGggZD0iTTc0LjcgMTU1LjAgQTExMCAxMTAgMCAwIDEgMTcwLjAgMTAwLjAiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzNiODJmNiIgc3Ryb2tlLXdpZHRoPSI0NiIvPjxyZWN0IHg9IjMzMCIgeT0iMTk4IiB3aWR0aD0iMjIiIGhlaWdodD0iMjIiIHJ4PSI0IiBmaWxsPSIjM2I4MmY2Ii8+PHRleHQgeD0iMzY0IiB5PSIyMTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMiIgZmlsbD0iI2NiZDVlMSI+TmV0d29yayAgMzAwPC90ZXh0Pjwvc3ZnPg==
- **Base Width:** 762
- **Base Height:** 517
- **Notes:**
  - 1,800 for the year. Learning and security tools are free or already paid for.

