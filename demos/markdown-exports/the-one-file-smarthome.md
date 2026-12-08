<!--THEONEFILE_CONFIG
{
  "nodeData": {
    "hub": {
      "shape": "hub",
      "name": "Home Hub",
      "ip": "Green, Zigbee and Thread",
      "role": "Home Assistant",
      "tags": [
        "core",
        "hub"
      ],
      "notes": [
        "<h3>Home Hub</h3><p>Runs Home Assistant with a built in Zigbee and Thread radio.</p><ul><li>94 devices</li><li>31 automations</li><li>Nightly backup to the cloud</li></ul><pre><code>automation: leak_shutoff\ntrigger: sink or washer leak\naction: close the main valve, flash the hall red</code></pre>"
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
    "lr-l1": {
      "shape": "smart-bulb",
      "name": "Ceiling 1",
      "ip": "Zigbee bulb",
      "role": "",
      "tags": [
        "lights"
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
      "groupId": "grp-living-lights",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "lr-l2": {
      "shape": "smart-bulb",
      "name": "Ceiling 2",
      "ip": "Zigbee bulb",
      "role": "",
      "tags": [
        "lights"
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
      "groupId": "grp-living-lights",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "lr-l3": {
      "shape": "smart-bulb",
      "name": "Ceiling 3",
      "ip": "Zigbee bulb",
      "role": "",
      "tags": [
        "lights"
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
      "groupId": "grp-living-lights",
      "ping": {
        "enabled": false,
        "protocol": "http",
        "customUrl": "",
        "timeout": 3000,
        "status": "unknown",
        "lastCheck": null
      }
    },
    "lr-tv": {
      "shape": "smart-tv",
      "name": "TV",
      "ip": "Wi Fi",
      "role": "",
      "tags": [
        "media"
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
    "lr-spk": {
      "shape": "smart-speaker",
      "name": "Soundbar",
      "ip": "Wi Fi",
      "role": "",
      "tags": [
        "media"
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
    "lr-motion": {
      "shape": "motion-sensor",
      "name": "Living Motion",
      "ip": "Zigbee",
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
      },
      "fovEnabled": true,
      "fovAngle": 110,
      "fovDistance": 271,
      "fovRotation": 45,
      "fovColor": "#10b981",
      "fovOpacity": 15,
      "fovAnimationType": "pulse",
      "fovAnimate": true,
      "fovSpeed": 3,
      "fovBorderColor": "#10b981",
      "fovBorderOpacity": 50
    },
    "k-plug": {
      "shape": "smart-plug",
      "name": "Coffee Plug",
      "ip": "Zigbee router",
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
    "k-lights": {
      "shape": "smart-bulb",
      "name": "Kitchen Lights",
      "ip": "Zigbee",
      "role": "",
      "tags": [
        "lights"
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
    "k-smoke": {
      "shape": "smoke-detector",
      "name": "Smoke Alarm",
      "ip": "Zigbee",
      "role": "",
      "tags": [
        "safety"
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
      },
      "fovEnabled": true,
      "fovAngle": 360,
      "fovDistance": 149,
      "fovColor": "#ef4444",
      "fovOpacity": 12,
      "fovAnimationType": "pulse",
      "fovAnimate": false,
      "fovBorderColor": "#ef4444",
      "fovBorderOpacity": 40
    },
    "k-leak": {
      "shape": "sensor",
      "name": "Sink Leak",
      "ip": "Zigbee",
      "role": "",
      "tags": [
        "safety"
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
    "k-speaker": {
      "shape": "smart-speaker",
      "name": "Kitchen Speaker",
      "ip": "Thread border router",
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
    "k-temp": {
      "shape": "sensor",
      "name": "Fridge Temp",
      "ip": "Thread",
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
    "e-bell": {
      "shape": "doorbell",
      "name": "Doorbell",
      "ip": "Wi Fi, 2K",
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
      },
      "fovEnabled": true,
      "fovAngle": 85,
      "fovDistance": 203,
      "fovRotation": 0,
      "fovColor": "#f59e0b",
      "fovOpacity": 18,
      "fovAnimationType": "sweep",
      "fovAnimate": false,
      "fovBorderColor": "#f59e0b",
      "fovBorderOpacity": 60
    },
    "e-lock": {
      "shape": "smart-lock",
      "name": "Front Lock",
      "ip": "Thread",
      "role": "",
      "tags": [
        "security"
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
    "e-motion": {
      "shape": "motion-sensor",
      "name": "Hall Motion",
      "ip": "Zigbee",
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
      },
      "fovEnabled": true,
      "fovAngle": 110,
      "fovDistance": 271,
      "fovRotation": 0,
      "fovColor": "#10b981",
      "fovOpacity": 15,
      "fovAnimationType": "pulse",
      "fovAnimate": true,
      "fovSpeed": 3,
      "fovBorderColor": "#10b981",
      "fovBorderOpacity": 50
    },
    "g-door": {
      "shape": "garage",
      "name": "Garage Door",
      "ip": "Wi Fi relay",
      "role": "",
      "tags": [
        "security"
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
    "g-ev": {
      "shape": "smart-plug",
      "name": "EV Charger",
      "ip": "Wi Fi, 11 kW",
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
    "g-cam": {
      "shape": "camera",
      "name": "Garage Cam",
      "ip": "PoE",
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
      },
      "fovEnabled": true,
      "fovAngle": 85,
      "fovDistance": 311,
      "fovRotation": 315,
      "fovColor": "#f59e0b",
      "fovOpacity": 18,
      "fovAnimationType": "sweep",
      "fovAnimate": false,
      "fovBorderColor": "#f59e0b",
      "fovBorderOpacity": 60
    },
    "u-valve": {
      "shape": "smart-plug",
      "name": "Water Main Valve",
      "ip": "Zigbee",
      "role": "",
      "tags": [
        "safety"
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
    "u-washer": {
      "shape": "smart-plug",
      "name": "Washer Plug",
      "ip": "Zigbee router, power meter",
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
    "u-leak": {
      "shape": "sensor",
      "name": "Washer Leak",
      "ip": "Zigbee",
      "role": "",
      "tags": [
        "safety"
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
    "u-vac": {
      "shape": "vacuum",
      "name": "Robot Vacuum",
      "ip": "Roborock S8, Wi Fi",
      "role": "",
      "tags": [
        "cleaning"
      ],
      "notes": [
        "<h3>Cleaning schedule</h3><ul><li>Weekdays at 10:00 while the house is empty</li><li>Skips the office during calls</li><li>Docks under the utility shelf</li></ul>"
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
    "u-dock": {
      "shape": "square",
      "name": "Vacuum Dock",
      "ip": "Self empty dock",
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
    "o-lamp": {
      "shape": "smart-bulb",
      "name": "Desk Lamp",
      "ip": "Zigbee",
      "role": "",
      "tags": [
        "lights"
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
    "o-blinds": {
      "shape": "smart-plug",
      "name": "Office Blinds",
      "ip": "Thread",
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
    "o-air": {
      "shape": "sensor",
      "name": "Air Quality",
      "ip": "Thread, CO2 and VOC",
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
    "b-hum": {
      "shape": "sensor",
      "name": "Humidity",
      "ip": "Zigbee",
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
    "b-fan": {
      "shape": "smart-plug",
      "name": "Bath Fan",
      "ip": "Zigbee switch",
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
    "p-cam": {
      "shape": "camera",
      "name": "Patio Cam",
      "ip": "PoE",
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
      },
      "fovEnabled": true,
      "fovAngle": 85,
      "fovDistance": 406,
      "fovRotation": 135,
      "fovColor": "#f59e0b",
      "fovOpacity": 18,
      "fovAnimationType": "sweep",
      "fovAnimate": false,
      "fovBorderColor": "#f59e0b",
      "fovBorderOpacity": 60
    },
    "p-lights": {
      "shape": "smart-plug",
      "name": "String Lights",
      "ip": "Outdoor plug",
      "role": "",
      "tags": [
        "lights"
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
    "p-sprinkler": {
      "shape": "sprinkler",
      "name": "Sprinkler Zone 1",
      "ip": "Wi Fi controller",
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
      "fovAngle": 180,
      "fovDistance": 271,
      "fovRotation": 270,
      "fovColor": "#06b6d4",
      "fovOpacity": 20,
      "fovAnimationType": "spin",
      "fovAnimate": true,
      "fovSpeed": 6
    }
  },
  "edgeData": {
    "list": [
      {
        "id": "edge-ground-50",
        "from": "hub",
        "to": "lr-l1",
        "width": 3.5,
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
        "id": "edge-ground-51",
        "from": "hub",
        "to": "lr-l2",
        "width": 3.5,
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
        "id": "edge-ground-52",
        "from": "hub",
        "to": "lr-l3",
        "width": 3.5,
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
        "id": "edge-ground-53",
        "from": "hub",
        "to": "lr-motion",
        "width": 3.5,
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
        "id": "edge-ground-54",
        "from": "hub",
        "to": "lr-tv",
        "width": 3.5,
        "color": "#38bdf8",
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
        "id": "edge-ground-55",
        "from": "hub",
        "to": "lr-spk",
        "width": 3.5,
        "color": "#38bdf8",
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
        "id": "edge-ground-56",
        "from": "hub",
        "to": "k-plug",
        "width": 3.5,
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
        "id": "edge-ground-57",
        "from": "k-plug",
        "to": "k-lights",
        "width": 3.5,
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
        "id": "edge-ground-58",
        "from": "k-plug",
        "to": "k-leak",
        "width": 3.5,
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
        "id": "edge-ground-59",
        "from": "k-lights",
        "to": "k-smoke",
        "width": 3.5,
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
        "id": "edge-ground-60",
        "from": "hub",
        "to": "k-speaker",
        "width": 3.5,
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
        "id": "edge-ground-61",
        "from": "k-speaker",
        "to": "k-temp",
        "width": 3.5,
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
        "id": "edge-ground-62",
        "from": "k-speaker",
        "to": "o-blinds",
        "width": 3.5,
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
        "id": "edge-ground-63",
        "from": "k-speaker",
        "to": "o-air",
        "width": 3.5,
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
        "id": "edge-ground-64",
        "from": "k-lights",
        "to": "e-motion",
        "width": 3.5,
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
        "id": "edge-ground-65",
        "from": "k-speaker",
        "to": "e-lock",
        "width": 3.5,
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
        "id": "edge-ground-66",
        "from": "e-lock",
        "to": "e-bell",
        "width": 3.5,
        "color": "#38bdf8",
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
        "id": "edge-ground-67",
        "from": "g-door",
        "to": "g-ev",
        "width": 3.5,
        "color": "#38bdf8",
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
        "id": "edge-ground-68",
        "from": "hub",
        "to": "u-washer",
        "width": 3.5,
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
        "id": "edge-ground-69",
        "from": "u-washer",
        "to": "u-valve",
        "width": 3.5,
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
        "id": "edge-ground-70",
        "from": "u-washer",
        "to": "u-leak",
        "width": 3.5,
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
        "id": "edge-ground-71",
        "from": "u-washer",
        "to": "o-lamp",
        "width": 3.5,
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
        "id": "edge-ground-72",
        "from": "o-lamp",
        "to": "b-hum",
        "width": 3.5,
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
        "id": "edge-ground-73",
        "from": "b-hum",
        "to": "b-fan",
        "width": 3.5,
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
        "id": "edge-ground-74",
        "from": "u-leak",
        "to": "u-valve",
        "width": 4.7,
        "color": "#f59e0b",
        "direction": "forward",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "Leak closes valve",
        "animate": true,
        "animationStyle": "arrows",
        "animationSpeed": 1.5,
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-ground-75",
        "from": "e-bell",
        "to": "lr-tv",
        "width": 4.7,
        "color": "#f59e0b",
        "direction": "forward",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dashed",
        "routing": "straight",
        "label": "Doorbell on TV",
        "waypoints": [
          {
            "x": 2993,
            "y": 517
          },
          {
            "x": 1233,
            "y": 517
          }
        ],
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-ground-76",
        "from": "p-cam",
        "to": "p-lights",
        "width": 3.5,
        "color": "#38bdf8",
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
        "id": "edge-ground-77",
        "from": "p-lights",
        "to": "p-sprinkler",
        "width": 3.5,
        "color": "#38bdf8",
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
        "id": "edge-ground-78",
        "from": "p-cam",
        "to": "g-cam",
        "width": 4.7,
        "color": "#3b82f6",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "solid",
        "routing": "straight",
        "label": "PoE to garage switch",
        "_pairIndex": 0,
        "_pairTotal": 1
      },
      {
        "id": "edge-ground-79",
        "from": "u-vac",
        "to": "u-dock",
        "width": 4.7,
        "color": "#f59e0b",
        "direction": "none",
        "type": "main",
        "notes": [],
        "fromPort": "",
        "toPort": "",
        "lineStyle": "dotted",
        "routing": "straight",
        "label": "Docks here",
        "_pairIndex": 0,
        "_pairTotal": 1
      }
    ]
  },
  "rectData": {
    "list": [
      {
        "id": "rect-ground-3",
        "x": 204,
        "y": 408,
        "width": 1219,
        "height": 870,
        "color": "#3b82f6",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-6",
        "x": 1423,
        "y": 408,
        "width": 1082,
        "height": 870,
        "color": "#f59e0b",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-9",
        "x": 2505,
        "y": 408,
        "width": 610,
        "height": 870,
        "color": "#a855f7",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-12",
        "x": 3115,
        "y": 408,
        "width": 609,
        "height": 870,
        "color": "#64748b",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-15",
        "x": 204,
        "y": 1278,
        "width": 812,
        "height": 815,
        "color": "#14b8a6",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-18",
        "x": 1016,
        "y": 1278,
        "width": 948,
        "height": 815,
        "color": "#06b6d4",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-21",
        "x": 1964,
        "y": 1278,
        "width": 541,
        "height": 815,
        "color": "#ec4899",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-23",
        "x": 2505,
        "y": 1278,
        "width": 1219,
        "height": 815,
        "color": "#22c55e",
        "style": "filled",
        "lineStyle": "solid",
        "fillOpacity": 0.1,
        "borderWidth": 2,
        "notes": []
      },
      {
        "id": "rect-ground-26",
        "x": 204,
        "y": 399,
        "width": 2518,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-27",
        "x": 2885,
        "y": 399,
        "width": 351,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-28",
        "x": 3602,
        "y": 399,
        "width": 122,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-29",
        "x": 195,
        "y": 408,
        "width": 19,
        "height": 1685,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-30",
        "x": 204,
        "y": 2084,
        "width": 2301,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-31",
        "x": 3714,
        "y": 408,
        "width": 19,
        "height": 870,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-32",
        "x": 1413,
        "y": 408,
        "width": 19,
        "height": 353,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-33",
        "x": 1413,
        "y": 979,
        "width": 19,
        "height": 299,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-34",
        "x": 2496,
        "y": 408,
        "width": 19,
        "height": 517,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-35",
        "x": 2496,
        "y": 1060,
        "width": 19,
        "height": 218,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-36",
        "x": 3105,
        "y": 408,
        "width": 19,
        "height": 299,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-37",
        "x": 3105,
        "y": 843,
        "width": 19,
        "height": 435,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-38",
        "x": 204,
        "y": 1268,
        "width": 271,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-39",
        "x": 597,
        "y": 1268,
        "width": 663,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-40",
        "x": 1382,
        "y": 1268,
        "width": 772,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-41",
        "x": 2262,
        "y": 1268,
        "width": 528,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-42",
        "x": 2952,
        "y": 1268,
        "width": 772,
        "height": 19,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-43",
        "x": 1007,
        "y": 1278,
        "width": 19,
        "height": 326,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-44",
        "x": 1007,
        "y": 1726,
        "width": 19,
        "height": 367,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-45",
        "x": 1955,
        "y": 1278,
        "width": 19,
        "height": 584,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-46",
        "x": 1955,
        "y": 1971,
        "width": 19,
        "height": 122,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      },
      {
        "id": "rect-ground-47",
        "x": 2496,
        "y": 1278,
        "width": 19,
        "height": 815,
        "color": "#94a3b8",
        "style": "filled",
        "lineStyle": "wall",
        "fillOpacity": 0.5,
        "borderWidth": 1,
        "notes": []
      }
    ]
  },
  "textData": {
    "list": [
      {
        "id": "text-ground-1",
        "x": 150,
        "y": 245,
        "content": "Maple House: Ground Floor",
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
        "id": "text-ground-2",
        "x": 150,
        "y": 310,
        "content": "Rooms are zones, devices sit where they are mounted, lines show the radio mesh",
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
        "id": "text-ground-4",
        "x": 237,
        "y": 471,
        "content": "Living Room",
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
        "id": "text-ground-5",
        "x": 237,
        "y": 514,
        "content": "Movie scene, ceiling lights grouped",
        "fontSize": 20,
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
        "id": "text-ground-7",
        "x": 1455,
        "y": 471,
        "content": "Kitchen",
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
        "id": "text-ground-8",
        "x": 1455,
        "y": 514,
        "content": "Leak and smoke protection",
        "fontSize": 20,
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
        "id": "text-ground-10",
        "x": 2538,
        "y": 471,
        "content": "Entry",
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
        "id": "text-ground-11",
        "x": 2538,
        "y": 514,
        "content": "Front door",
        "fontSize": 20,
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
        "id": "text-ground-13",
        "x": 3147,
        "y": 471,
        "content": "Garage",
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
        "id": "text-ground-14",
        "x": 3147,
        "y": 514,
        "content": "EV charging",
        "fontSize": 20,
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
        "id": "text-ground-16",
        "x": 237,
        "y": 1340,
        "content": "Utility",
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
        "id": "text-ground-17",
        "x": 237,
        "y": 1384,
        "content": "Washer and water main",
        "fontSize": 20,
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
        "id": "text-ground-19",
        "x": 1049,
        "y": 1340,
        "content": "Office",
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
        "id": "text-ground-20",
        "x": 1049,
        "y": 1384,
        "content": "Focus mode",
        "fontSize": 20,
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
        "id": "text-ground-22",
        "x": 1996,
        "y": 1340,
        "content": "Bath",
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
        "id": "text-ground-24",
        "x": 2538,
        "y": 1340,
        "content": "Back Patio",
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
        "id": "text-ground-25",
        "x": 2538,
        "y": 1384,
        "content": "Outdoor, irrigation zone 1",
        "fontSize": 20,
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
        "id": "text-ground-49",
        "x": 2939,
        "y": 2243,
        "content": "Press play on the Robot Vacuum recording to watch the cleaning route",
        "fontSize": 24,
        "color": "#94a3b8",
        "fontWeight": "normal",
        "fontStyle": "italic",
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
        "id": "img-ground-48",
        "name": "North arrow",
        "x": 3371.5,
        "y": 150.5,
        "width": 203,
        "height": 223,
        "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyMjAiIGhlaWdodD0iMjQwIiB2aWV3Qm94PSIwIDAgMjIwIDI0MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjIxNiIgaGVpZ2h0PSIyMzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMTAiIGN5PSIxMzAiIHI9IjgwIiBmaWxsPSJub25lIiBzdHJva2U9IiM2NDc0OGIiIHN0cm9rZS13aWR0aD0iNCIvPjxwYXRoIGQ9Ik0xMTAgNTYgTDEzNCAxMzAgTDExMCAxMTggTDg2IDEzMCBaIiBmaWxsPSIjZjQzZjVlIi8+PHBhdGggZD0iTTExMCAyMDQgTDEzNCAxMzAgTDExMCAxNDIgTDg2IDEzMCBaIiBmaWxsPSIjOTRhM2I4Ii8+PHRleHQgeD0iMTEwIiB5PSI0NCIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjM0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIj5OPC90ZXh0Pjwvc3ZnPg==",
        "opacity": 1,
        "border": "none",
        "shadow": "none",
        "notes": [
          "The front door faces north onto Maple Street."
        ],
        "baseWidth": 203,
        "baseHeight": 223
      }
    ]
  },
  "edgeLegend": {
    "#84cc16": "Zigbee mesh",
    "#c084fc": "Thread",
    "#38bdf8": "Wi Fi",
    "#3b82f6": "Ethernet",
    "#f59e0b": "Automation link"
  },
  "zoneLegend": {
    "#10b981": "Motion sensor",
    "#ef4444": "Smoke alarm",
    "#f59e0b": "Camera view",
    "#06b6d4": "Sprinkler spray"
  },
  "zonePresets": {},
  "nodePositions": {
    "hub": {
      "x": 827,
      "y": 748
    },
    "lr-l1": {
      "x": 421,
      "y": 1088
    },
    "lr-l2": {
      "x": 719,
      "y": 1088
    },
    "lr-l3": {
      "x": 1016,
      "y": 1088
    },
    "lr-tv": {
      "x": 1233,
      "y": 653
    },
    "lr-spk": {
      "x": 1233,
      "y": 897
    },
    "lr-motion": {
      "x": 285,
      "y": 1196
    },
    "k-plug": {
      "x": 1626,
      "y": 680
    },
    "k-lights": {
      "x": 1964,
      "y": 680
    },
    "k-smoke": {
      "x": 2302,
      "y": 680
    },
    "k-leak": {
      "x": 1626,
      "y": 1088
    },
    "k-speaker": {
      "x": 1964,
      "y": 1088
    },
    "k-temp": {
      "x": 2302,
      "y": 1088
    },
    "e-bell": {
      "x": 2993,
      "y": 558
    },
    "e-lock": {
      "x": 2803,
      "y": 870
    },
    "e-motion": {
      "x": 2803,
      "y": 1169
    },
    "g-door": {
      "x": 3426,
      "y": 653
    },
    "g-ev": {
      "x": 3426,
      "y": 925
    },
    "g-cam": {
      "x": 3616,
      "y": 1183
    },
    "u-valve": {
      "x": 421,
      "y": 1577
    },
    "u-washer": {
      "x": 773,
      "y": 1577
    },
    "u-leak": {
      "x": 773,
      "y": 1876
    },
    "u-vac": {
      "x": 421,
      "y": 1876
    },
    "u-dock": {
      "x": 285,
      "y": 1984
    },
    "o-lamp": {
      "x": 1233,
      "y": 1577
    },
    "o-blinds": {
      "x": 1639,
      "y": 1577
    },
    "o-air": {
      "x": 1436,
      "y": 1876
    },
    "b-hum": {
      "x": 2235,
      "y": 1577
    },
    "b-fan": {
      "x": 2235,
      "y": 1876
    },
    "p-cam": {
      "x": 2614,
      "y": 1495
    },
    "p-lights": {
      "x": 2993,
      "y": 1876
    },
    "p-sprinkler": {
      "x": 3426,
      "y": 1672
    }
  },
  "nodeSizes": {
    "hub": 76,
    "lr-l1": 43,
    "lr-l2": 43,
    "lr-l3": 43,
    "lr-tv": 54,
    "lr-spk": 46,
    "lr-motion": 38,
    "k-plug": 43,
    "k-lights": 46,
    "k-smoke": 41,
    "k-leak": 38,
    "k-speaker": 46,
    "k-temp": 38,
    "e-bell": 43,
    "e-lock": 43,
    "e-motion": 38,
    "g-door": 51,
    "g-ev": 46,
    "g-cam": 38,
    "u-valve": 43,
    "u-washer": 43,
    "u-leak": 38,
    "u-vac": 46,
    "u-dock": 30,
    "o-lamp": 41,
    "o-blinds": 41,
    "o-air": 38,
    "b-hum": 38,
    "b-fan": 41,
    "p-cam": 38,
    "p-lights": 41,
    "p-sprinkler": 43
  },
  "nodeStyles": {
    "hub": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "lr-l1": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "lr-l2": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "lr-l3": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "lr-tv": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "lr-spk": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "lr-motion": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "k-plug": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "k-lights": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "k-smoke": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "k-leak": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "k-speaker": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "k-temp": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "e-bell": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "e-lock": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "e-motion": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "g-door": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "g-ev": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "g-cam": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "u-valve": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "u-washer": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "u-leak": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "u-vac": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "u-dock": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "o-lamp": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "o-blinds": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "o-air": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "b-hum": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "b-fan": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "p-cam": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "p-lights": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    },
    "p-sprinkler": {
      "all": {
        "titleSize": 30,
        "subSize": 22
      }
    }
  },
  "page": {
    "title": "Maple House Smart Home",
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
    "canvasTemplate": "blueprint",
    "motionTrailsEnabled": true,
    "motionTrailLength": 8,
    "motionTrailStyle": "solid",
    "motionTrailArrow": true,
    "showPortLabels": true,
    "snapToGrid": true,
    "canvasWidth": 4000,
    "canvasHeight": 2400,
    "layerNames": {
      "layer1": "Lighting",
      "layer2": "Security",
      "layer3": "Climate",
      "layer4": "Media"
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
    "tab-smarthome-upstairs": {
      "zoom": 0.9803921568627451,
      "panX": -40,
      "panY": -280
    }
  },
  "documentTabs": [
    {
      "id": "main",
      "name": "Ground Floor",
      "nodes": {
        "hub": {
          "shape": "hub",
          "name": "Home Hub",
          "ip": "Green, Zigbee and Thread",
          "role": "Home Assistant",
          "tags": [
            "core",
            "hub"
          ],
          "notes": [
            "<h3>Home Hub</h3><p>Runs Home Assistant with a built in Zigbee and Thread radio.</p><ul><li>94 devices</li><li>31 automations</li><li>Nightly backup to the cloud</li></ul><pre><code>automation: leak_shutoff\ntrigger: sink or washer leak\naction: close the main valve, flash the hall red</code></pre>"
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
        "lr-l1": {
          "shape": "smart-bulb",
          "name": "Ceiling 1",
          "ip": "Zigbee bulb",
          "role": "",
          "tags": [
            "lights"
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
          "groupId": "grp-living-lights",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "lr-l2": {
          "shape": "smart-bulb",
          "name": "Ceiling 2",
          "ip": "Zigbee bulb",
          "role": "",
          "tags": [
            "lights"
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
          "groupId": "grp-living-lights",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "lr-l3": {
          "shape": "smart-bulb",
          "name": "Ceiling 3",
          "ip": "Zigbee bulb",
          "role": "",
          "tags": [
            "lights"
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
          "groupId": "grp-living-lights",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "lr-tv": {
          "shape": "smart-tv",
          "name": "TV",
          "ip": "Wi Fi",
          "role": "",
          "tags": [
            "media"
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
        "lr-spk": {
          "shape": "smart-speaker",
          "name": "Soundbar",
          "ip": "Wi Fi",
          "role": "",
          "tags": [
            "media"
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
        "lr-motion": {
          "shape": "motion-sensor",
          "name": "Living Motion",
          "ip": "Zigbee",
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
          },
          "fovEnabled": true,
          "fovAngle": 110,
          "fovDistance": 271,
          "fovRotation": 45,
          "fovColor": "#10b981",
          "fovOpacity": 15,
          "fovAnimationType": "pulse",
          "fovAnimate": true,
          "fovSpeed": 3,
          "fovBorderColor": "#10b981",
          "fovBorderOpacity": 50
        },
        "k-plug": {
          "shape": "smart-plug",
          "name": "Coffee Plug",
          "ip": "Zigbee router",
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
        "k-lights": {
          "shape": "smart-bulb",
          "name": "Kitchen Lights",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "lights"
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
        "k-smoke": {
          "shape": "smoke-detector",
          "name": "Smoke Alarm",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "safety"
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 149,
          "fovColor": "#ef4444",
          "fovOpacity": 12,
          "fovAnimationType": "pulse",
          "fovAnimate": false,
          "fovBorderColor": "#ef4444",
          "fovBorderOpacity": 40
        },
        "k-leak": {
          "shape": "sensor",
          "name": "Sink Leak",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "safety"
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
        "k-speaker": {
          "shape": "smart-speaker",
          "name": "Kitchen Speaker",
          "ip": "Thread border router",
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
        "k-temp": {
          "shape": "sensor",
          "name": "Fridge Temp",
          "ip": "Thread",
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
        "e-bell": {
          "shape": "doorbell",
          "name": "Doorbell",
          "ip": "Wi Fi, 2K",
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
          },
          "fovEnabled": true,
          "fovAngle": 85,
          "fovDistance": 203,
          "fovRotation": 0,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "e-lock": {
          "shape": "smart-lock",
          "name": "Front Lock",
          "ip": "Thread",
          "role": "",
          "tags": [
            "security"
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
        "e-motion": {
          "shape": "motion-sensor",
          "name": "Hall Motion",
          "ip": "Zigbee",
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
          },
          "fovEnabled": true,
          "fovAngle": 110,
          "fovDistance": 271,
          "fovRotation": 0,
          "fovColor": "#10b981",
          "fovOpacity": 15,
          "fovAnimationType": "pulse",
          "fovAnimate": true,
          "fovSpeed": 3,
          "fovBorderColor": "#10b981",
          "fovBorderOpacity": 50
        },
        "g-door": {
          "shape": "garage",
          "name": "Garage Door",
          "ip": "Wi Fi relay",
          "role": "",
          "tags": [
            "security"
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
        "g-ev": {
          "shape": "smart-plug",
          "name": "EV Charger",
          "ip": "Wi Fi, 11 kW",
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
        "g-cam": {
          "shape": "camera",
          "name": "Garage Cam",
          "ip": "PoE",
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
          },
          "fovEnabled": true,
          "fovAngle": 85,
          "fovDistance": 311,
          "fovRotation": 315,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "u-valve": {
          "shape": "smart-plug",
          "name": "Water Main Valve",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "safety"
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
        "u-washer": {
          "shape": "smart-plug",
          "name": "Washer Plug",
          "ip": "Zigbee router, power meter",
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
        "u-leak": {
          "shape": "sensor",
          "name": "Washer Leak",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "safety"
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
        "u-vac": {
          "shape": "vacuum",
          "name": "Robot Vacuum",
          "ip": "Roborock S8, Wi Fi",
          "role": "",
          "tags": [
            "cleaning"
          ],
          "notes": [
            "<h3>Cleaning schedule</h3><ul><li>Weekdays at 10:00 while the house is empty</li><li>Skips the office during calls</li><li>Docks under the utility shelf</li></ul>"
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
        "u-dock": {
          "shape": "square",
          "name": "Vacuum Dock",
          "ip": "Self empty dock",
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
        "o-lamp": {
          "shape": "smart-bulb",
          "name": "Desk Lamp",
          "ip": "Zigbee",
          "role": "",
          "tags": [
            "lights"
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
        "o-blinds": {
          "shape": "smart-plug",
          "name": "Office Blinds",
          "ip": "Thread",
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
        "o-air": {
          "shape": "sensor",
          "name": "Air Quality",
          "ip": "Thread, CO2 and VOC",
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
        "b-hum": {
          "shape": "sensor",
          "name": "Humidity",
          "ip": "Zigbee",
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
        "b-fan": {
          "shape": "smart-plug",
          "name": "Bath Fan",
          "ip": "Zigbee switch",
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
        "p-cam": {
          "shape": "camera",
          "name": "Patio Cam",
          "ip": "PoE",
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
          },
          "fovEnabled": true,
          "fovAngle": 85,
          "fovDistance": 406,
          "fovRotation": 135,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "p-lights": {
          "shape": "smart-plug",
          "name": "String Lights",
          "ip": "Outdoor plug",
          "role": "",
          "tags": [
            "lights"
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
        "p-sprinkler": {
          "shape": "sprinkler",
          "name": "Sprinkler Zone 1",
          "ip": "Wi Fi controller",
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
          "fovAngle": 180,
          "fovDistance": 271,
          "fovRotation": 270,
          "fovColor": "#06b6d4",
          "fovOpacity": 20,
          "fovAnimationType": "spin",
          "fovAnimate": true,
          "fovSpeed": 6
        }
      },
      "edges": {
        "list": [
          {
            "id": "edge-ground-50",
            "from": "hub",
            "to": "lr-l1",
            "width": 3.5,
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
            "id": "edge-ground-51",
            "from": "hub",
            "to": "lr-l2",
            "width": 3.5,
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
            "id": "edge-ground-52",
            "from": "hub",
            "to": "lr-l3",
            "width": 3.5,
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
            "id": "edge-ground-53",
            "from": "hub",
            "to": "lr-motion",
            "width": 3.5,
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
            "id": "edge-ground-54",
            "from": "hub",
            "to": "lr-tv",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-ground-55",
            "from": "hub",
            "to": "lr-spk",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-ground-56",
            "from": "hub",
            "to": "k-plug",
            "width": 3.5,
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
            "id": "edge-ground-57",
            "from": "k-plug",
            "to": "k-lights",
            "width": 3.5,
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
            "id": "edge-ground-58",
            "from": "k-plug",
            "to": "k-leak",
            "width": 3.5,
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
            "id": "edge-ground-59",
            "from": "k-lights",
            "to": "k-smoke",
            "width": 3.5,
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
            "id": "edge-ground-60",
            "from": "hub",
            "to": "k-speaker",
            "width": 3.5,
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
            "id": "edge-ground-61",
            "from": "k-speaker",
            "to": "k-temp",
            "width": 3.5,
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
            "id": "edge-ground-62",
            "from": "k-speaker",
            "to": "o-blinds",
            "width": 3.5,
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
            "id": "edge-ground-63",
            "from": "k-speaker",
            "to": "o-air",
            "width": 3.5,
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
            "id": "edge-ground-64",
            "from": "k-lights",
            "to": "e-motion",
            "width": 3.5,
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
            "id": "edge-ground-65",
            "from": "k-speaker",
            "to": "e-lock",
            "width": 3.5,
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
            "id": "edge-ground-66",
            "from": "e-lock",
            "to": "e-bell",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-ground-67",
            "from": "g-door",
            "to": "g-ev",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-ground-68",
            "from": "hub",
            "to": "u-washer",
            "width": 3.5,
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
            "id": "edge-ground-69",
            "from": "u-washer",
            "to": "u-valve",
            "width": 3.5,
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
            "id": "edge-ground-70",
            "from": "u-washer",
            "to": "u-leak",
            "width": 3.5,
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
            "id": "edge-ground-71",
            "from": "u-washer",
            "to": "o-lamp",
            "width": 3.5,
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
            "id": "edge-ground-72",
            "from": "o-lamp",
            "to": "b-hum",
            "width": 3.5,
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
            "id": "edge-ground-73",
            "from": "b-hum",
            "to": "b-fan",
            "width": 3.5,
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
            "id": "edge-ground-74",
            "from": "u-leak",
            "to": "u-valve",
            "width": 4.7,
            "color": "#f59e0b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Leak closes valve",
            "animate": true,
            "animationStyle": "arrows",
            "animationSpeed": 1.5,
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-ground-75",
            "from": "e-bell",
            "to": "lr-tv",
            "width": 4.7,
            "color": "#f59e0b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Doorbell on TV",
            "waypoints": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ],
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-ground-76",
            "from": "p-cam",
            "to": "p-lights",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-ground-77",
            "from": "p-lights",
            "to": "p-sprinkler",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-ground-78",
            "from": "p-cam",
            "to": "g-cam",
            "width": 4.7,
            "color": "#3b82f6",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "PoE to garage switch",
            "_pairIndex": 0,
            "_pairTotal": 1
          },
          {
            "id": "edge-ground-79",
            "from": "u-vac",
            "to": "u-dock",
            "width": 4.7,
            "color": "#f59e0b",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "label": "Docks here",
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "hub": {
          "x": 827,
          "y": 748
        },
        "lr-l1": {
          "x": 421,
          "y": 1088
        },
        "lr-l2": {
          "x": 719,
          "y": 1088
        },
        "lr-l3": {
          "x": 1016,
          "y": 1088
        },
        "lr-tv": {
          "x": 1233,
          "y": 653
        },
        "lr-spk": {
          "x": 1233,
          "y": 897
        },
        "lr-motion": {
          "x": 285,
          "y": 1196
        },
        "k-plug": {
          "x": 1626,
          "y": 680
        },
        "k-lights": {
          "x": 1964,
          "y": 680
        },
        "k-smoke": {
          "x": 2302,
          "y": 680
        },
        "k-leak": {
          "x": 1626,
          "y": 1088
        },
        "k-speaker": {
          "x": 1964,
          "y": 1088
        },
        "k-temp": {
          "x": 2302,
          "y": 1088
        },
        "e-bell": {
          "x": 2993,
          "y": 558
        },
        "e-lock": {
          "x": 2803,
          "y": 870
        },
        "e-motion": {
          "x": 2803,
          "y": 1169
        },
        "g-door": {
          "x": 3426,
          "y": 653
        },
        "g-ev": {
          "x": 3426,
          "y": 925
        },
        "g-cam": {
          "x": 3616,
          "y": 1183
        },
        "u-valve": {
          "x": 421,
          "y": 1577
        },
        "u-washer": {
          "x": 773,
          "y": 1577
        },
        "u-leak": {
          "x": 773,
          "y": 1876
        },
        "u-vac": {
          "x": 421,
          "y": 1876
        },
        "u-dock": {
          "x": 285,
          "y": 1984
        },
        "o-lamp": {
          "x": 1233,
          "y": 1577
        },
        "o-blinds": {
          "x": 1639,
          "y": 1577
        },
        "o-air": {
          "x": 1436,
          "y": 1876
        },
        "b-hum": {
          "x": 2235,
          "y": 1577
        },
        "b-fan": {
          "x": 2235,
          "y": 1876
        },
        "p-cam": {
          "x": 2614,
          "y": 1495
        },
        "p-lights": {
          "x": 2993,
          "y": 1876
        },
        "p-sprinkler": {
          "x": 3426,
          "y": 1672
        }
      },
      "sizes": {
        "hub": 76,
        "lr-l1": 43,
        "lr-l2": 43,
        "lr-l3": 43,
        "lr-tv": 54,
        "lr-spk": 46,
        "lr-motion": 38,
        "k-plug": 43,
        "k-lights": 46,
        "k-smoke": 41,
        "k-leak": 38,
        "k-speaker": 46,
        "k-temp": 38,
        "e-bell": 43,
        "e-lock": 43,
        "e-motion": 38,
        "g-door": 51,
        "g-ev": 46,
        "g-cam": 38,
        "u-valve": 43,
        "u-washer": 43,
        "u-leak": 38,
        "u-vac": 46,
        "u-dock": 30,
        "o-lamp": 41,
        "o-blinds": 41,
        "o-air": 38,
        "b-hum": 38,
        "b-fan": 41,
        "p-cam": 38,
        "p-lights": 41,
        "p-sprinkler": 43
      },
      "styles": {
        "hub": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "lr-l1": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "lr-l2": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "lr-l3": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "lr-tv": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "lr-spk": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "lr-motion": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "k-plug": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "k-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "k-smoke": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "k-leak": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "k-speaker": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "k-temp": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "e-bell": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "e-lock": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "e-motion": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "g-door": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "g-ev": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "g-cam": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "u-valve": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "u-washer": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "u-leak": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "u-vac": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "u-dock": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "o-lamp": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "o-blinds": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "o-air": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "b-hum": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "b-fan": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "p-cam": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "p-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "p-sprinkler": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        }
      },
      "legend": {
        "#84cc16": "Zigbee mesh",
        "#c084fc": "Thread",
        "#38bdf8": "Wi Fi",
        "#3b82f6": "Ethernet",
        "#f59e0b": "Automation link"
      },
      "rects": {
        "list": [
          {
            "id": "rect-ground-3",
            "x": 204,
            "y": 408,
            "width": 1219,
            "height": 870,
            "color": "#3b82f6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-6",
            "x": 1423,
            "y": 408,
            "width": 1082,
            "height": 870,
            "color": "#f59e0b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-9",
            "x": 2505,
            "y": 408,
            "width": 610,
            "height": 870,
            "color": "#a855f7",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-12",
            "x": 3115,
            "y": 408,
            "width": 609,
            "height": 870,
            "color": "#64748b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-15",
            "x": 204,
            "y": 1278,
            "width": 812,
            "height": 815,
            "color": "#14b8a6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-18",
            "x": 1016,
            "y": 1278,
            "width": 948,
            "height": 815,
            "color": "#06b6d4",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-21",
            "x": 1964,
            "y": 1278,
            "width": 541,
            "height": 815,
            "color": "#ec4899",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-23",
            "x": 2505,
            "y": 1278,
            "width": 1219,
            "height": 815,
            "color": "#22c55e",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-ground-26",
            "x": 204,
            "y": 399,
            "width": 2518,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-27",
            "x": 2885,
            "y": 399,
            "width": 351,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-28",
            "x": 3602,
            "y": 399,
            "width": 122,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-29",
            "x": 195,
            "y": 408,
            "width": 19,
            "height": 1685,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-30",
            "x": 204,
            "y": 2084,
            "width": 2301,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-31",
            "x": 3714,
            "y": 408,
            "width": 19,
            "height": 870,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-32",
            "x": 1413,
            "y": 408,
            "width": 19,
            "height": 353,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-33",
            "x": 1413,
            "y": 979,
            "width": 19,
            "height": 299,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-34",
            "x": 2496,
            "y": 408,
            "width": 19,
            "height": 517,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-35",
            "x": 2496,
            "y": 1060,
            "width": 19,
            "height": 218,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-36",
            "x": 3105,
            "y": 408,
            "width": 19,
            "height": 299,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-37",
            "x": 3105,
            "y": 843,
            "width": 19,
            "height": 435,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-38",
            "x": 204,
            "y": 1268,
            "width": 271,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-39",
            "x": 597,
            "y": 1268,
            "width": 663,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-40",
            "x": 1382,
            "y": 1268,
            "width": 772,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-41",
            "x": 2262,
            "y": 1268,
            "width": 528,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-42",
            "x": 2952,
            "y": 1268,
            "width": 772,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-43",
            "x": 1007,
            "y": 1278,
            "width": 19,
            "height": 326,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-44",
            "x": 1007,
            "y": 1726,
            "width": 19,
            "height": 367,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-45",
            "x": 1955,
            "y": 1278,
            "width": 19,
            "height": 584,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-46",
            "x": 1955,
            "y": 1971,
            "width": 19,
            "height": 122,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-ground-47",
            "x": 2496,
            "y": 1278,
            "width": 19,
            "height": 815,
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
            "id": "text-ground-1",
            "x": 150,
            "y": 245,
            "content": "Maple House: Ground Floor",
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
            "id": "text-ground-2",
            "x": 150,
            "y": 310,
            "content": "Rooms are zones, devices sit where they are mounted, lines show the radio mesh",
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
            "id": "text-ground-4",
            "x": 237,
            "y": 471,
            "content": "Living Room",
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
            "id": "text-ground-5",
            "x": 237,
            "y": 514,
            "content": "Movie scene, ceiling lights grouped",
            "fontSize": 20,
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
            "id": "text-ground-7",
            "x": 1455,
            "y": 471,
            "content": "Kitchen",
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
            "id": "text-ground-8",
            "x": 1455,
            "y": 514,
            "content": "Leak and smoke protection",
            "fontSize": 20,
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
            "id": "text-ground-10",
            "x": 2538,
            "y": 471,
            "content": "Entry",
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
            "id": "text-ground-11",
            "x": 2538,
            "y": 514,
            "content": "Front door",
            "fontSize": 20,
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
            "id": "text-ground-13",
            "x": 3147,
            "y": 471,
            "content": "Garage",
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
            "id": "text-ground-14",
            "x": 3147,
            "y": 514,
            "content": "EV charging",
            "fontSize": 20,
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
            "id": "text-ground-16",
            "x": 237,
            "y": 1340,
            "content": "Utility",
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
            "id": "text-ground-17",
            "x": 237,
            "y": 1384,
            "content": "Washer and water main",
            "fontSize": 20,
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
            "id": "text-ground-19",
            "x": 1049,
            "y": 1340,
            "content": "Office",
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
            "id": "text-ground-20",
            "x": 1049,
            "y": 1384,
            "content": "Focus mode",
            "fontSize": 20,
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
            "id": "text-ground-22",
            "x": 1996,
            "y": 1340,
            "content": "Bath",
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
            "id": "text-ground-24",
            "x": 2538,
            "y": 1340,
            "content": "Back Patio",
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
            "id": "text-ground-25",
            "x": 2538,
            "y": 1384,
            "content": "Outdoor, irrigation zone 1",
            "fontSize": 20,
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
            "id": "text-ground-49",
            "x": 2939,
            "y": 2243,
            "content": "Press play on the Robot Vacuum recording to watch the cleaning route",
            "fontSize": 24,
            "color": "#94a3b8",
            "fontWeight": "normal",
            "fontStyle": "italic",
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
            "id": "img-ground-48",
            "name": "North arrow",
            "x": 3371.5,
            "y": 150.5,
            "width": 203,
            "height": 223,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyMjAiIGhlaWdodD0iMjQwIiB2aWV3Qm94PSIwIDAgMjIwIDI0MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjIxNiIgaGVpZ2h0PSIyMzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMTAiIGN5PSIxMzAiIHI9IjgwIiBmaWxsPSJub25lIiBzdHJva2U9IiM2NDc0OGIiIHN0cm9rZS13aWR0aD0iNCIvPjxwYXRoIGQ9Ik0xMTAgNTYgTDEzNCAxMzAgTDExMCAxMTggTDg2IDEzMCBaIiBmaWxsPSIjZjQzZjVlIi8+PHBhdGggZD0iTTExMCAyMDQgTDEzNCAxMzAgTDExMCAxNDIgTDg2IDEzMCBaIiBmaWxsPSIjOTRhM2I4Ii8+PHRleHQgeD0iMTEwIiB5PSI0NCIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjM0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIj5OPC90ZXh0Pjwvc3ZnPg==",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "The front door faces north onto Maple Street."
            ],
            "baseWidth": 203,
            "baseHeight": 223
          }
        ]
      },
      "pageState": {
        "title": "Maple House Smart Home",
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
        "canvasTemplate": "blueprint",
        "motionTrailsEnabled": true,
        "motionTrailLength": 8,
        "motionTrailStyle": "solid",
        "motionTrailArrow": true,
        "showPortLabels": true,
        "snapToGrid": true,
        "canvasWidth": 4000,
        "canvasHeight": 2400,
        "layerNames": {
          "layer1": "Lighting",
          "layer2": "Security",
          "layer3": "Climate",
          "layer4": "Media"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "autoPingEnabled": false,
        "autoPingInterval": 60
      },
      "k": 1.3537245719303381
    },
    {
      "id": "tab-smarthome-upstairs",
      "name": "Upstairs and Garden",
      "nodes": {
        "up-thermo": {
          "shape": "thermostat",
          "name": "Thermostat",
          "ip": "Ecobee Premium, Thread",
          "role": "",
          "tags": [
            "climate"
          ],
          "notes": [
            "<h3>Climate schedule</h3><table><thead><tr><th>Time</th><th>Heat</th><th>Cool</th></tr></thead><tbody><tr><td>06:30</td><td>20.5 C</td><td>25 C</td></tr><tr><td>09:00</td><td>18 C</td><td>27 C</td></tr><tr><td>17:00</td><td>20.5 C</td><td>25 C</td></tr><tr><td>22:30</td><td>18 C</td><td>24 C</td></tr></tbody></table>"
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
        "up-router": {
          "shape": "router",
          "name": "Upstairs Mesh Node",
          "ip": "Wi Fi 6E",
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
        "pb-lamp1": {
          "shape": "smart-bulb",
          "name": "Bedside Left",
          "ip": "Zigbee",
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
          "groupId": "grp-bedside",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "pb-lamp2": {
          "shape": "smart-bulb",
          "name": "Bedside Right",
          "ip": "Zigbee",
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
          "groupId": "grp-bedside",
          "ping": {
            "enabled": false,
            "protocol": "http",
            "customUrl": "",
            "timeout": 3000,
            "status": "unknown",
            "lastCheck": null
          }
        },
        "pb-blinds": {
          "shape": "smart-plug",
          "name": "Bedroom Blinds",
          "ip": "Thread",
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
        "pb-temp": {
          "shape": "sensor",
          "name": "Bedroom Temp",
          "ip": "Zigbee",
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
        "pb-smoke": {
          "shape": "smoke-detector",
          "name": "Smoke Alarm",
          "ip": "Zigbee",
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
          },
          "fovEnabled": true,
          "fovAngle": 360,
          "fovDistance": 152,
          "fovColor": "#ef4444",
          "fovOpacity": 12,
          "fovAnimationType": "pulse",
          "fovAnimate": false,
          "fovBorderColor": "#ef4444",
          "fovBorderOpacity": 40
        },
        "kr-night": {
          "shape": "smart-bulb",
          "name": "Night Light",
          "ip": "Zigbee",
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
        "kr-speaker": {
          "shape": "smart-speaker",
          "name": "Kids Speaker",
          "ip": "Wi Fi",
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
        "kr-window": {
          "shape": "sensor",
          "name": "Window Contact",
          "ip": "Zigbee",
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
        "gr-plug": {
          "shape": "smart-plug",
          "name": "Heater Plug",
          "ip": "Zigbee router",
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
        "gr-window": {
          "shape": "sensor",
          "name": "Guest Window",
          "ip": "Zigbee",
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
        "ba-fan": {
          "shape": "smart-plug",
          "name": "Bath Fan",
          "ip": "Zigbee switch",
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
        "ba-hum": {
          "shape": "sensor",
          "name": "Humidity",
          "ip": "Zigbee",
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
        "la-motion": {
          "shape": "motion-sensor",
          "name": "Landing Motion",
          "ip": "Zigbee",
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
          },
          "fovEnabled": true,
          "fovAngle": 110,
          "fovDistance": 276,
          "fovRotation": 45,
          "fovColor": "#10b981",
          "fovOpacity": 15,
          "fovAnimationType": "pulse",
          "fovAnimate": true,
          "fovSpeed": 3,
          "fovBorderColor": "#10b981",
          "fovBorderOpacity": 50
        },
        "la-lights": {
          "shape": "smart-bulb",
          "name": "Stair Lights",
          "ip": "Zigbee",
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
        "gd-weather": {
          "shape": "sensor",
          "name": "Weather Station",
          "ip": "Wi Fi, rain and wind",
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
        "gd-sprk2": {
          "shape": "sprinkler",
          "name": "Zone 2 Beds",
          "ip": "Drip",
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
          "fovAngle": 120,
          "fovDistance": 221,
          "fovRotation": 270,
          "fovColor": "#06b6d4",
          "fovOpacity": 20,
          "fovAnimationType": "spin",
          "fovAnimate": true,
          "fovSpeed": 6
        },
        "gd-sprk3": {
          "shape": "sprinkler",
          "name": "Zone 3 Lawn",
          "ip": "Rotor",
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
          "fovAngle": 270,
          "fovDistance": 179,
          "fovRotation": 270,
          "fovColor": "#06b6d4",
          "fovOpacity": 18,
          "fovAnimationType": "spin",
          "fovAnimate": true,
          "fovSpeed": 8
        },
        "gd-shedcam": {
          "shape": "camera",
          "name": "Shed Cam",
          "ip": "Wi Fi",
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
          },
          "fovEnabled": true,
          "fovAngle": 85,
          "fovDistance": 359,
          "fovRotation": 315,
          "fovColor": "#f59e0b",
          "fovOpacity": 18,
          "fovAnimationType": "sweep",
          "fovAnimate": false,
          "fovBorderColor": "#f59e0b",
          "fovBorderOpacity": 60
        },
        "gd-ap": {
          "shape": "access-point",
          "name": "Garden AP",
          "ip": "Outdoor, Wi Fi 6",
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
        "gd-lights": {
          "shape": "smart-plug",
          "name": "Path Lights",
          "ip": "Zigbee outdoor",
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
            "id": "edge-upstairs-34",
            "from": "gr-plug",
            "to": "gr-window",
            "width": 3.5,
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
            "id": "edge-upstairs-35",
            "from": "gr-plug",
            "to": "kr-night",
            "width": 3.5,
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
            "id": "edge-upstairs-36",
            "from": "kr-night",
            "to": "kr-window",
            "width": 3.5,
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
            "id": "edge-upstairs-37",
            "from": "kr-night",
            "to": "pb-lamp2",
            "width": 3.5,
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
            "id": "edge-upstairs-38",
            "from": "pb-lamp2",
            "to": "pb-lamp1",
            "width": 3.5,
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
            "id": "edge-upstairs-39",
            "from": "pb-lamp2",
            "to": "pb-smoke",
            "width": 3.5,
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
            "id": "edge-upstairs-40",
            "from": "pb-lamp1",
            "to": "pb-temp",
            "width": 3.5,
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
            "id": "edge-upstairs-41",
            "from": "up-thermo",
            "to": "pb-blinds",
            "width": 3.5,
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
            "id": "edge-upstairs-42",
            "from": "la-lights",
            "to": "gr-plug",
            "width": 3.5,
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
            "id": "edge-upstairs-43",
            "from": "la-lights",
            "to": "la-motion",
            "width": 3.5,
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
            "id": "edge-upstairs-44",
            "from": "la-motion",
            "to": "ba-hum",
            "width": 3.5,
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
            "id": "edge-upstairs-45",
            "from": "ba-hum",
            "to": "ba-fan",
            "width": 3.5,
            "color": "#84cc16",
            "direction": "none",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dotted",
            "routing": "straight",
            "_pairIndex": 0,
            "_pairTotal": 2
          },
          {
            "id": "edge-upstairs-46",
            "from": "up-router",
            "to": "kr-speaker",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-upstairs-47",
            "from": "up-router",
            "to": "gd-ap",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-upstairs-48",
            "from": "gd-ap",
            "to": "gd-weather",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-upstairs-49",
            "from": "gd-ap",
            "to": "gd-shedcam",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-upstairs-50",
            "from": "la-lights",
            "to": "gd-lights",
            "width": 3.5,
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
            "id": "edge-upstairs-51",
            "from": "gd-ap",
            "to": "gd-sprk2",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-upstairs-52",
            "from": "gd-ap",
            "to": "gd-sprk3",
            "width": 3.5,
            "color": "#38bdf8",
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
            "id": "edge-upstairs-53",
            "from": "ba-hum",
            "to": "ba-fan",
            "width": 4.7,
            "color": "#f59e0b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "solid",
            "routing": "straight",
            "label": "Over 70 percent: fan on",
            "_pairIndex": 1,
            "_pairTotal": 2
          },
          {
            "id": "edge-upstairs-54",
            "from": "gd-weather",
            "to": "gd-sprk3",
            "width": 4.7,
            "color": "#f59e0b",
            "direction": "forward",
            "type": "main",
            "notes": [],
            "fromPort": "",
            "toPort": "",
            "lineStyle": "dashed",
            "routing": "straight",
            "label": "Rain skips watering",
            "waypoints": [
              {
                "x": 3766,
                "y": 570
              },
              {
                "x": 3766,
                "y": 1177
              }
            ],
            "_pairIndex": 0,
            "_pairTotal": 1
          }
        ]
      },
      "positions": {
        "up-thermo": {
          "x": 1958,
          "y": 1522
        },
        "up-router": {
          "x": 1467,
          "y": 1522
        },
        "pb-lamp1": {
          "x": 430,
          "y": 652
        },
        "pb-lamp2": {
          "x": 1103,
          "y": 652
        },
        "pb-blinds": {
          "x": 767,
          "y": 528
        },
        "pb-temp": {
          "x": 767,
          "y": 956
        },
        "pb-smoke": {
          "x": 1159,
          "y": 1066
        },
        "kr-night": {
          "x": 1538,
          "y": 652
        },
        "kr-speaker": {
          "x": 1958,
          "y": 652
        },
        "kr-window": {
          "x": 1748,
          "y": 1011
        },
        "gr-plug": {
          "x": 2519,
          "y": 652
        },
        "gr-window": {
          "x": 2519,
          "y": 1011
        },
        "ba-fan": {
          "x": 430,
          "y": 1536
        },
        "ba-hum": {
          "x": 795,
          "y": 1536
        },
        "la-motion": {
          "x": 1131,
          "y": 1701
        },
        "la-lights": {
          "x": 2448,
          "y": 1522
        },
        "gd-weather": {
          "x": 3402,
          "y": 570
        },
        "gd-sprk2": {
          "x": 3177,
          "y": 956
        },
        "gd-sprk3": {
          "x": 3626,
          "y": 1177
        },
        "gd-shedcam": {
          "x": 3710,
          "y": 1867
        },
        "gd-ap": {
          "x": 3149,
          "y": 1370
        },
        "gd-lights": {
          "x": 3289,
          "y": 1798
        }
      },
      "sizes": {
        "up-thermo": 55,
        "up-router": 50,
        "pb-lamp1": 39,
        "pb-lamp2": 39,
        "pb-blinds": 41,
        "pb-temp": 36,
        "pb-smoke": 36,
        "kr-night": 39,
        "kr-speaker": 41,
        "kr-window": 36,
        "gr-plug": 41,
        "gr-window": 36,
        "ba-fan": 39,
        "ba-hum": 36,
        "la-motion": 36,
        "la-lights": 41,
        "gd-weather": 44,
        "gd-sprk2": 39,
        "gd-sprk3": 39,
        "gd-shedcam": 39,
        "gd-ap": 41,
        "gd-lights": 39
      },
      "styles": {
        "up-thermo": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "up-router": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pb-lamp1": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pb-lamp2": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pb-blinds": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pb-temp": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "pb-smoke": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "kr-night": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "kr-speaker": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "kr-window": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gr-plug": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gr-window": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "ba-fan": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "ba-hum": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "la-motion": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "la-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gd-weather": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gd-sprk2": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gd-sprk3": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gd-shedcam": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gd-ap": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        },
        "gd-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22
          }
        }
      },
      "legend": {
        "#84cc16": "Zigbee mesh",
        "#c084fc": "Thread",
        "#38bdf8": "Wi Fi",
        "#f59e0b": "Automation link"
      },
      "rects": {
        "list": [
          {
            "id": "rect-upstairs-3",
            "x": 206,
            "y": 376,
            "width": 1121,
            "height": 856,
            "color": "#8b5cf6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-upstairs-6",
            "x": 1327,
            "y": 376,
            "width": 841,
            "height": 856,
            "color": "#ec4899",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-upstairs-9",
            "x": 2168,
            "y": 376,
            "width": 701,
            "height": 856,
            "color": "#14b8a6",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-upstairs-11",
            "x": 206,
            "y": 1232,
            "width": 841,
            "height": 580,
            "color": "#06b6d4",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-upstairs-13",
            "x": 1047,
            "y": 1232,
            "width": 1822,
            "height": 580,
            "color": "#64748b",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-upstairs-16",
            "x": 2953,
            "y": 376,
            "width": 897,
            "height": 1712,
            "color": "#22c55e",
            "style": "filled",
            "lineStyle": "solid",
            "fillOpacity": 0.1,
            "borderWidth": 2,
            "notes": []
          },
          {
            "id": "rect-upstairs-19",
            "x": 206,
            "y": 367,
            "width": 2663,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-20",
            "x": 196,
            "y": 376,
            "width": 19,
            "height": 1436,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-21",
            "x": 206,
            "y": 1802,
            "width": 2663,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-22",
            "x": 2859,
            "y": 376,
            "width": 19,
            "height": 1436,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-23",
            "x": 1317,
            "y": 376,
            "width": 19,
            "height": 690,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-24",
            "x": 1317,
            "y": 1204,
            "width": 19,
            "height": 28,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-25",
            "x": 2158,
            "y": 376,
            "width": 19,
            "height": 690,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-26",
            "x": 2158,
            "y": 1204,
            "width": 19,
            "height": 28,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-27",
            "x": 206,
            "y": 1222,
            "width": 645,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-28",
            "x": 991,
            "y": 1222,
            "width": 420,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-29",
            "x": 1552,
            "y": 1222,
            "width": 700,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-30",
            "x": 2392,
            "y": 1222,
            "width": 477,
            "height": 19,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-31",
            "x": 1037,
            "y": 1232,
            "width": 19,
            "height": 166,
            "color": "#94a3b8",
            "style": "filled",
            "lineStyle": "wall",
            "fillOpacity": 0.5,
            "borderWidth": 1,
            "notes": []
          },
          {
            "id": "rect-upstairs-32",
            "x": 1037,
            "y": 1536,
            "width": 19,
            "height": 276,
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
            "id": "text-upstairs-1",
            "x": 150,
            "y": 211,
            "content": "Maple House: Upstairs and Garden",
            "fontSize": 61,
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
            "id": "text-upstairs-2",
            "x": 150,
            "y": 277,
            "content": "Bedrooms, climate and the garden",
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
            "id": "text-upstairs-4",
            "x": 240,
            "y": 440,
            "content": "Primary Bedroom",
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
            "id": "text-upstairs-5",
            "x": 240,
            "y": 484,
            "content": "Sleep scene at 22:30",
            "fontSize": 21,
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
            "id": "text-upstairs-7",
            "x": 1361,
            "y": 440,
            "content": "Kids Room",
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
            "id": "text-upstairs-8",
            "x": 1361,
            "y": 484,
            "content": "Night light, quiet hours",
            "fontSize": 21,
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
            "id": "text-upstairs-10",
            "x": 2202,
            "y": 440,
            "content": "Guest Room",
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
            "id": "text-upstairs-12",
            "x": 240,
            "y": 1296,
            "content": "Primary Bath",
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
            "id": "text-upstairs-14",
            "x": 1081,
            "y": 1296,
            "content": "Landing",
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
            "id": "text-upstairs-15",
            "x": 1081,
            "y": 1340,
            "content": "Stairs and linen closet",
            "fontSize": 21,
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
            "id": "text-upstairs-17",
            "x": 2987,
            "y": 440,
            "content": "Garden",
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
            "id": "text-upstairs-18",
            "x": 2987,
            "y": 484,
            "content": "Irrigation zones 2 to 4, shed",
            "fontSize": 21,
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
            "id": "text-upstairs-55",
            "x": 655,
            "y": 1922,
            "content": "Scenes",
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
            "id": "text-upstairs-56",
            "x": 655,
            "y": 1977,
            "content": "Good morning: blinds open, heat to 20.5 C, kitchen speaker plays the news\nSleep: bedside lamps fade over 10 minutes, doors locked, cameras armed\nAway: everything off, vacuum runs, thermostat to eco",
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
        "list": [
          {
            "id": "img-upstairs-33",
            "name": "Energy this week",
            "x": 1936.5,
            "y": 1894.5,
            "width": 883,
            "height": 455,
            "src": "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSI2NDAiIGhlaWdodD0iMzIyIiB2aWV3Qm94PSIwIDAgNjQwIDMyMiI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjYzNiIgaGVpZ2h0PSIzMTgiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48dGV4dCB4PSIzMiIgeT0iNTYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIzMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2YxZjVmOSI+RW5lcmd5IHRoaXMgd2VlazwvdGV4dD48dGV4dCB4PSIzMiIgeT0iMTE0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjIiIGZpbGw9IiNjYmQ1ZTEiPkhlYXQgcHVtcDwvdGV4dD48cmVjdCB4PSIyNTAiIHk9IjkyIiB3aWR0aD0iMzAwIiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iI2Y1OWUwYiIvPjx0ZXh0IHg9IjU2MiIgeT0iMTE0IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjYxIGtXaDwvdGV4dD48dGV4dCB4PSIzMiIgeT0iMTY2IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjIiIGZpbGw9IiNjYmQ1ZTEiPkVWIGNoYXJnZXI8L3RleHQ+PHJlY3QgeD0iMjUwIiB5PSIxNDQiIHdpZHRoPSIyMzYiIGhlaWdodD0iMjgiIHJ4PSI2IiBmaWxsPSIjMjJjNTVlIi8+PHRleHQgeD0iNDk4IiB5PSIxNjYiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMCIgZmlsbD0iIzk0YTNiOCI+NDgga1doPC90ZXh0Pjx0ZXh0IHg9IjMyIiB5PSIyMTgiIGZvbnQtZmFtaWx5PSJTZWdvZSBVSSwgSGVsdmV0aWNhLCBBcmlhbCwgc2Fucy1zZXJpZiIgZm9udC1zaXplPSIyMiIgZmlsbD0iI2NiZDVlMSI+S2l0Y2hlbjwvdGV4dD48cmVjdCB4PSIyNTAiIHk9IjE5NiIgd2lkdGg9IjkzIiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iIzM4YmRmOCIvPjx0ZXh0IHg9IjM1NSIgeT0iMjE4IiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjE5IGtXaDwvdGV4dD48dGV4dCB4PSIzMiIgeT0iMjcwIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjIiIGZpbGw9IiNjYmQ1ZTEiPk9mZmljZTwvdGV4dD48cmVjdCB4PSIyNTAiIHk9IjI0OCIgd2lkdGg9IjQ0IiBoZWlnaHQ9IjI4IiByeD0iNiIgZmlsbD0iI2E4NTVmNyIvPjx0ZXh0IHg9IjMwNiIgeT0iMjcwIiBmb250LWZhbWlseT0iU2Vnb2UgVUksIEhlbHZldGljYSwgQXJpYWwsIHNhbnMtc2VyaWYiIGZvbnQtc2l6ZT0iMjAiIGZpbGw9IiM5NGEzYjgiPjkga1doPC90ZXh0Pjwvc3ZnPg==",
            "opacity": 1,
            "border": "none",
            "shadow": "none",
            "notes": [
              "Exported from the Home Assistant energy dashboard on Sunday night."
            ],
            "baseWidth": 883,
            "baseHeight": 455
          }
        ]
      },
      "pageState": {
        "title": "Maple House Smart Home",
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
        "canvasTemplate": "blueprint",
        "motionTrailsEnabled": true,
        "motionTrailLength": 8,
        "motionTrailStyle": "solid",
        "motionTrailArrow": true,
        "showPortLabels": true,
        "snapToGrid": true,
        "canvasWidth": 4000,
        "canvasHeight": 2500,
        "layerNames": {
          "layer1": "Lighting",
          "layer2": "Security",
          "layer3": "Climate",
          "layer4": "Media"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "autoPingEnabled": false,
        "autoPingInterval": 60
      },
      "k": 1.3801756587202008
    }
  ],
  "currentTabIndex": 0,
  "encryptedSections": {
    "Household guide": {
      "encrypted": false,
      "data": "<h3>Maple House guide</h3><p>Everything here runs locally on the Home Hub. If the internet is down, lights, locks and alarms keep working.</p><h4>Scenes</h4><ul><li><b>Good morning:</b> blinds open, heat to 20.5 C, kitchen speaker plays the news</li><li><b>Movie:</b> living room ceiling group to 10 percent, TV and soundbar on</li><li><b>Away:</b> everything off, vacuum runs, cameras armed</li></ul><h4>If something breaks</h4><ol><li>Check the Home Hub light: solid green is fine</li><li>Pull the plug for ten seconds</li><li>Still broken: call Sam on the fridge list</li></ol>"
    },
    "Device inventory": {
      "encrypted": false,
      "data": "<h3>Devices by radio</h3><table><thead><tr><th>Radio</th><th>Devices</th><th>Battery</th></tr></thead><tbody><tr><td>Zigbee</td><td>32</td><td>14</td></tr><tr><td>Thread</td><td>11</td><td>6</td></tr><tr><td>Wi Fi</td><td>16</td><td>0</td></tr><tr><td>Ethernet</td><td>3</td><td>0</td></tr></tbody></table><p>Batteries were last swapped in October. Smoke alarms get new ones every spring.</p>"
    },
    "Codes and keys": {
      "encrypted": true,
      "data": "ENCRYPTED:{\"v\":2,\"kdf\":\"PBKDF2-SHA256\",\"iter\":600000,\"salt\":\"jjm97lfhjQ7CNEzTdmQwPA==\",\"iv\":\"2IosvqMJ0tjWhdIH\",\"ct\":\"xa4qChRdS3Xxolj3fRYCEQ1Dxv7YntcXT4QdMoNkDTI7Yan2z7fmLW21jhmJX8A7YJyz0H0iXMrlJAyu9tYZLytYNEvQSoSWAW1eR3Lk7frtTNDQbnpo9YXiPMoWKRd+qluw5LYEz+FthJCqANVIx4jO2x6V9qTyUW3Yyfvej1e0zv7+73YtiWq/azt+d/qsz00xLFa++8XYHpnf6iClghelw+PFHZmfiZ14DaeP5nEQe50HUHG0hvAvBgOr8pb1Bb+hABCzGSHxI26iYqSD8D+VtnAjWzo42Srg51fYciIEGCQ27OytQhd79JLl4tv/7fyH9UaKtqZ1Ii2vqA+0BeWsvoM1JxsaAn+wDYNbryVrdgsDaxrpVXvuEYFVQ90zNFOnhUF6rm8TqkbVkM2uWWgFTx+dN6gnn1fUND+efwKPIBC8MrBkdlhlh0DJkRUE/D1/qU2yD6nrNdsnX9Ll/Oov+KEyOS+Sau6IGpddBPOwqmfWkra+xpv+OVm6raZU3hgxjXGzfJ//L/fxtSebIdKD3C8koQIbhrUDdUs5KD+sF7zf7wiaNBN/iLeMgH57Mm0M3U9+uuTwwhYsl/w5uLnjYNVGWK4ELdN90EkentAf+BNTpPI0Ok17e+k2SbSYMpgRxw==\"}"
    }
  },
  "auditLog": [
    {
      "timestamp": 1796682810025,
      "type": "export",
      "description": "Exported CSV: maple-house-smart-home.csv",
      "details": {},
      "tab": "Ground Floor"
    }
  ],
  "savedStyleSets": [],
  "recordings": [
    {
      "id": "rec-vacuum-route",
      "name": "Robot Vacuum: weekday cleaning route",
      "created": "2026-12-07T12:00:00.000Z",
      "duration": 11200,
      "frames": [
        {
          "time": 0,
          "positions": {
            "u-vac": {
              "x": 421,
              "y": 1876
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 100,
          "positions": {
            "u-vac": {
              "x": 421,
              "y": 1876
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 200,
          "positions": {
            "u-vac": {
              "x": 421,
              "y": 1876
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 300,
          "positions": {
            "u-vac": {
              "x": 421,
              "y": 1876
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 400,
          "positions": {
            "u-vac": {
              "x": 426,
              "y": 1872
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 500,
          "positions": {
            "u-vac": {
              "x": 442,
              "y": 1860
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 600,
          "positions": {
            "u-vac": {
              "x": 469,
              "y": 1840
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 700,
          "positions": {
            "u-vac": {
              "x": 506,
              "y": 1812
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 800,
          "positions": {
            "u-vac": {
              "x": 552,
              "y": 1777
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 900,
          "positions": {
            "u-vac": {
              "x": 589,
              "y": 1749
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1000,
          "positions": {
            "u-vac": {
              "x": 616,
              "y": 1729
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1100,
          "positions": {
            "u-vac": {
              "x": 632,
              "y": 1717
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1200,
          "positions": {
            "u-vac": {
              "x": 637,
              "y": 1713
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1300,
          "positions": {
            "u-vac": {
              "x": 646,
              "y": 1712
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1400,
          "positions": {
            "u-vac": {
              "x": 674,
              "y": 1708
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1500,
          "positions": {
            "u-vac": {
              "x": 721,
              "y": 1702
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1600,
          "positions": {
            "u-vac": {
              "x": 787,
              "y": 1694
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1700,
          "positions": {
            "u-vac": {
              "x": 866,
              "y": 1684
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1800,
          "positions": {
            "u-vac": {
              "x": 932,
              "y": 1676
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 1900,
          "positions": {
            "u-vac": {
              "x": 979,
              "y": 1670
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2000,
          "positions": {
            "u-vac": {
              "x": 1007,
              "y": 1666
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2100,
          "positions": {
            "u-vac": {
              "x": 1016,
              "y": 1665
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2200,
          "positions": {
            "u-vac": {
              "x": 1023,
              "y": 1666
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2300,
          "positions": {
            "u-vac": {
              "x": 1043,
              "y": 1668
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2400,
          "positions": {
            "u-vac": {
              "x": 1077,
              "y": 1672
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2500,
          "positions": {
            "u-vac": {
              "x": 1124,
              "y": 1678
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2600,
          "positions": {
            "u-vac": {
              "x": 1184,
              "y": 1685
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2700,
          "positions": {
            "u-vac": {
              "x": 1255,
              "y": 1693
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2800,
          "positions": {
            "u-vac": {
              "x": 1315,
              "y": 1700
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 2900,
          "positions": {
            "u-vac": {
              "x": 1362,
              "y": 1706
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3000,
          "positions": {
            "u-vac": {
              "x": 1396,
              "y": 1710
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3100,
          "positions": {
            "u-vac": {
              "x": 1416,
              "y": 1712
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3200,
          "positions": {
            "u-vac": {
              "x": 1423,
              "y": 1713
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3300,
          "positions": {
            "u-vac": {
              "x": 1429,
              "y": 1717
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3400,
          "positions": {
            "u-vac": {
              "x": 1445,
              "y": 1731
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3500,
          "positions": {
            "u-vac": {
              "x": 1473,
              "y": 1753
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3600,
          "positions": {
            "u-vac": {
              "x": 1512,
              "y": 1785
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3700,
          "positions": {
            "u-vac": {
              "x": 1563,
              "y": 1825
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3800,
          "positions": {
            "u-vac": {
              "x": 1621,
              "y": 1872
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 3900,
          "positions": {
            "u-vac": {
              "x": 1672,
              "y": 1912
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4000,
          "positions": {
            "u-vac": {
              "x": 1711,
              "y": 1944
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4100,
          "positions": {
            "u-vac": {
              "x": 1739,
              "y": 1966
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4200,
          "positions": {
            "u-vac": {
              "x": 1755,
              "y": 1980
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4300,
          "positions": {
            "u-vac": {
              "x": 1761,
              "y": 1984
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4400,
          "positions": {
            "u-vac": {
              "x": 1761,
              "y": 1984
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4500,
          "positions": {
            "u-vac": {
              "x": 1761,
              "y": 1984
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4600,
          "positions": {
            "u-vac": {
              "x": 1761,
              "y": 1984
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4700,
          "positions": {
            "u-vac": {
              "x": 1750,
              "y": 1967
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4800,
          "positions": {
            "u-vac": {
              "x": 1718,
              "y": 1914
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 4900,
          "positions": {
            "u-vac": {
              "x": 1663,
              "y": 1827
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5000,
          "positions": {
            "u-vac": {
              "x": 1587,
              "y": 1705
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5100,
          "positions": {
            "u-vac": {
              "x": 1495,
              "y": 1557
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5200,
          "positions": {
            "u-vac": {
              "x": 1419,
              "y": 1435
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5300,
          "positions": {
            "u-vac": {
              "x": 1364,
              "y": 1348
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5400,
          "positions": {
            "u-vac": {
              "x": 1332,
              "y": 1295
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5500,
          "positions": {
            "u-vac": {
              "x": 1321,
              "y": 1278
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5600,
          "positions": {
            "u-vac": {
              "x": 1316,
              "y": 1273
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5700,
          "positions": {
            "u-vac": {
              "x": 1300,
              "y": 1259
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5800,
          "positions": {
            "u-vac": {
              "x": 1274,
              "y": 1235
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 5900,
          "positions": {
            "u-vac": {
              "x": 1238,
              "y": 1201
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6000,
          "positions": {
            "u-vac": {
              "x": 1191,
              "y": 1157
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6100,
          "positions": {
            "u-vac": {
              "x": 1134,
              "y": 1104
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6200,
          "positions": {
            "u-vac": {
              "x": 1068,
              "y": 1044
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6300,
          "positions": {
            "u-vac": {
              "x": 1011,
              "y": 991
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6400,
          "positions": {
            "u-vac": {
              "x": 964,
              "y": 947
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6500,
          "positions": {
            "u-vac": {
              "x": 928,
              "y": 913
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6600,
          "positions": {
            "u-vac": {
              "x": 902,
              "y": 889
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6700,
          "positions": {
            "u-vac": {
              "x": 886,
              "y": 875
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6800,
          "positions": {
            "u-vac": {
              "x": 881,
              "y": 870
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 6900,
          "positions": {
            "u-vac": {
              "x": 874,
              "y": 867
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7000,
          "positions": {
            "u-vac": {
              "x": 854,
              "y": 857
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7100,
          "positions": {
            "u-vac": {
              "x": 821,
              "y": 842
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7200,
          "positions": {
            "u-vac": {
              "x": 774,
              "y": 820
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7300,
          "positions": {
            "u-vac": {
              "x": 713,
              "y": 791
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7400,
          "positions": {
            "u-vac": {
              "x": 643,
              "y": 759
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7500,
          "positions": {
            "u-vac": {
              "x": 582,
              "y": 730
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7600,
          "positions": {
            "u-vac": {
              "x": 535,
              "y": 708
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7700,
          "positions": {
            "u-vac": {
              "x": 502,
              "y": 693
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7800,
          "positions": {
            "u-vac": {
              "x": 482,
              "y": 683
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 7900,
          "positions": {
            "u-vac": {
              "x": 475,
              "y": 680
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8000,
          "positions": {
            "u-vac": {
              "x": 475,
              "y": 680
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8100,
          "positions": {
            "u-vac": {
              "x": 475,
              "y": 680
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8200,
          "positions": {
            "u-vac": {
              "x": 475,
              "y": 680
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8300,
          "positions": {
            "u-vac": {
              "x": 476,
              "y": 687
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8400,
          "positions": {
            "u-vac": {
              "x": 478,
              "y": 708
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8500,
          "positions": {
            "u-vac": {
              "x": 481,
              "y": 744
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8600,
          "positions": {
            "u-vac": {
              "x": 487,
              "y": 793
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8700,
          "positions": {
            "u-vac": {
              "x": 493,
              "y": 857
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8800,
          "positions": {
            "u-vac": {
              "x": 501,
              "y": 935
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 8900,
          "positions": {
            "u-vac": {
              "x": 510,
              "y": 1023
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9000,
          "positions": {
            "u-vac": {
              "x": 518,
              "y": 1101
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9100,
          "positions": {
            "u-vac": {
              "x": 524,
              "y": 1165
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9200,
          "positions": {
            "u-vac": {
              "x": 530,
              "y": 1214
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9300,
          "positions": {
            "u-vac": {
              "x": 533,
              "y": 1250
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9400,
          "positions": {
            "u-vac": {
              "x": 535,
              "y": 1271
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9500,
          "positions": {
            "u-vac": {
              "x": 536,
              "y": 1278
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9600,
          "positions": {
            "u-vac": {
              "x": 531,
              "y": 1293
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9700,
          "positions": {
            "u-vac": {
              "x": 517,
              "y": 1340
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9800,
          "positions": {
            "u-vac": {
              "x": 492,
              "y": 1417
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 9900,
          "positions": {
            "u-vac": {
              "x": 459,
              "y": 1525
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10000,
          "positions": {
            "u-vac": {
              "x": 417,
              "y": 1656
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10100,
          "positions": {
            "u-vac": {
              "x": 384,
              "y": 1764
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10200,
          "positions": {
            "u-vac": {
              "x": 359,
              "y": 1841
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10300,
          "positions": {
            "u-vac": {
              "x": 345,
              "y": 1888
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10400,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10500,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10600,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10700,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10800,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 10900,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 11000,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 11100,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        },
        {
          "time": 11200,
          "positions": {
            "u-vac": {
              "x": 340,
              "y": 1903
            }
          },
          "waypoints": {
            "edge-ground-75": [
              {
                "x": 2993,
                "y": 517
              },
              {
                "x": 1233,
                "y": 517
              }
            ]
          },
          "rects": [],
          "texts": []
        }
      ]
    }
  ]
}
THEONEFILE_CONFIG-->

# Maple House Smart Home

> Exported from The One File on 2026-12-07T22:33:30.038Z

## Legend

- #84cc16: Zigbee mesh
- #c084fc: Thread
- #38bdf8: Wi Fi
- #3b82f6: Ethernet
- #f59e0b: Automation link

## Zone Legend

- #10b981: Motion sensor
- #ef4444: Smoke alarm
- #f59e0b: Camera view
- #06b6d4: Sprinkler spray

## Layers

- layer1: Lighting
- layer2: Security
- layer3: Climate
- layer4: Media

## Devices

### hub
- **Name:** Home Hub
- **Model:** Green, Zigbee and Thread
- **Role:** Home Assistant
- **Shape:** hub
- **Tags:** core; hub
- **Layer:** layer4
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 827, 748
- **Size:** 76
- **Notes:**
  - <h3>Home Hub</h3><p>Runs Home Assistant with a built in Zigbee and Thread radio.</p><ul><li>94 devices</li><li>31 automations</li><li>Nightly backup to the cloud</li></ul><pre><code>automation: leak_shutoff<br>trigger: sink or washer leak<br>action: close the main valve, flash the hall red</code></pre>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### lr-l1
- **Name:** Ceiling 1
- **Model:** Zigbee bulb
- **Role:** 
- **Shape:** smart-bulb
- **Tags:** lights
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-living-lights
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 421, 1088
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### lr-l2
- **Name:** Ceiling 2
- **Model:** Zigbee bulb
- **Role:** 
- **Shape:** smart-bulb
- **Tags:** lights
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-living-lights
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 719, 1088
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### lr-l3
- **Name:** Ceiling 3
- **Model:** Zigbee bulb
- **Role:** 
- **Shape:** smart-bulb
- **Tags:** lights
- **Layer:** layer1
- **Locked:** false
- **Group ID:** grp-living-lights
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1016, 1088
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### lr-tv
- **Name:** TV
- **Model:** Wi Fi
- **Role:** 
- **Shape:** smart-tv
- **Tags:** media
- **Layer:** layer4
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1233, 653
- **Size:** 54
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### lr-spk
- **Name:** Soundbar
- **Model:** Wi Fi
- **Role:** 
- **Shape:** smart-speaker
- **Tags:** media
- **Layer:** layer4
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1233, 897
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### lr-motion
- **Name:** Living Motion
- **Model:** Zigbee
- **Role:** 
- **Shape:** motion-sensor
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 110
- **Coverage Distance:** 271
- **Coverage Rotation:** 45
- **Coverage Color:** #10b981
- **Coverage Opacity:** 15
- **Coverage Animation Type:** pulse
- **Coverage Animate:** true
- **Coverage Speed:** 3
- **Coverage Border Color:** #10b981
- **Coverage Border Opacity:** 50
- **Position:** 285, 1196
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### k-plug
- **Name:** Coffee Plug
- **Model:** Zigbee router
- **Role:** 
- **Shape:** smart-plug
- **Tags:** energy
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1626, 680
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### k-lights
- **Name:** Kitchen Lights
- **Model:** Zigbee
- **Role:** 
- **Shape:** smart-bulb
- **Tags:** lights
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1964, 680
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### k-smoke
- **Name:** Smoke Alarm
- **Model:** Zigbee
- **Role:** 
- **Shape:** smoke-detector
- **Tags:** safety
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 360
- **Coverage Distance:** 149
- **Coverage Color:** #ef4444
- **Coverage Opacity:** 12
- **Coverage Animation Type:** pulse
- **Coverage Animate:** false
- **Coverage Border Color:** #ef4444
- **Coverage Border Opacity:** 40
- **Position:** 2302, 680
- **Size:** 41
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### k-leak
- **Name:** Sink Leak
- **Model:** Zigbee
- **Role:** 
- **Shape:** sensor
- **Tags:** safety
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1626, 1088
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### k-speaker
- **Name:** Kitchen Speaker
- **Model:** Thread border router
- **Role:** 
- **Shape:** smart-speaker
- **Tags:** _none_
- **Layer:** layer4
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1964, 1088
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### k-temp
- **Name:** Fridge Temp
- **Model:** Thread
- **Role:** 
- **Shape:** sensor
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2302, 1088
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### e-bell
- **Name:** Doorbell
- **Model:** Wi Fi, 2K
- **Role:** 
- **Shape:** doorbell
- **Tags:** camera
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 85
- **Coverage Distance:** 203
- **Coverage Rotation:** 0
- **Coverage Color:** #f59e0b
- **Coverage Opacity:** 18
- **Coverage Animation Type:** sweep
- **Coverage Animate:** false
- **Coverage Border Color:** #f59e0b
- **Coverage Border Opacity:** 60
- **Position:** 2993, 558
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### e-lock
- **Name:** Front Lock
- **Model:** Thread
- **Role:** 
- **Shape:** smart-lock
- **Tags:** security
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2803, 870
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### e-motion
- **Name:** Hall Motion
- **Model:** Zigbee
- **Role:** 
- **Shape:** motion-sensor
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 110
- **Coverage Distance:** 271
- **Coverage Rotation:** 0
- **Coverage Color:** #10b981
- **Coverage Opacity:** 15
- **Coverage Animation Type:** pulse
- **Coverage Animate:** true
- **Coverage Speed:** 3
- **Coverage Border Color:** #10b981
- **Coverage Border Opacity:** 50
- **Position:** 2803, 1169
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### g-door
- **Name:** Garage Door
- **Model:** Wi Fi relay
- **Role:** 
- **Shape:** garage
- **Tags:** security
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3426, 653
- **Size:** 51
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### g-ev
- **Name:** EV Charger
- **Model:** Wi Fi, 11 kW
- **Role:** 
- **Shape:** smart-plug
- **Tags:** energy
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 3426, 925
- **Size:** 46
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### g-cam
- **Name:** Garage Cam
- **Model:** PoE
- **Role:** 
- **Shape:** camera
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 85
- **Coverage Distance:** 311
- **Coverage Rotation:** 315
- **Coverage Color:** #f59e0b
- **Coverage Opacity:** 18
- **Coverage Animation Type:** sweep
- **Coverage Animate:** false
- **Coverage Border Color:** #f59e0b
- **Coverage Border Opacity:** 60
- **Position:** 3616, 1183
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### u-valve
- **Name:** Water Main Valve
- **Model:** Zigbee
- **Role:** 
- **Shape:** smart-plug
- **Tags:** safety
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 421, 1577
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### u-washer
- **Name:** Washer Plug
- **Model:** Zigbee router, power meter
- **Role:** 
- **Shape:** smart-plug
- **Tags:** energy
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 773, 1577
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### u-leak
- **Name:** Washer Leak
- **Model:** Zigbee
- **Role:** 
- **Shape:** sensor
- **Tags:** safety
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 773, 1876
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### u-vac
- **Name:** Robot Vacuum
- **Model:** Roborock S8, Wi Fi
- **Role:** 
- **Shape:** vacuum
- **Tags:** cleaning
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 421, 1876
- **Size:** 46
- **Notes:**
  - <h3>Cleaning schedule</h3><ul><li>Weekdays at 10:00 while the house is empty</li><li>Skips the office during calls</li><li>Docks under the utility shelf</li></ul>
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### u-dock
- **Name:** Vacuum Dock
- **Model:** Self empty dock
- **Role:** 
- **Shape:** square
- **Tags:** _none_
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 285, 1984
- **Size:** 30
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### o-lamp
- **Name:** Desk Lamp
- **Model:** Zigbee
- **Role:** 
- **Shape:** smart-bulb
- **Tags:** lights
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1233, 1577
- **Size:** 41
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### o-blinds
- **Name:** Office Blinds
- **Model:** Thread
- **Role:** 
- **Shape:** smart-plug
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1639, 1577
- **Size:** 41
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### o-air
- **Name:** Air Quality
- **Model:** Thread, CO2 and VOC
- **Role:** 
- **Shape:** sensor
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 1436, 1876
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### b-hum
- **Name:** Humidity
- **Model:** Zigbee
- **Role:** 
- **Shape:** sensor
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2235, 1577
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### b-fan
- **Name:** Bath Fan
- **Model:** Zigbee switch
- **Role:** 
- **Shape:** smart-plug
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2235, 1876
- **Size:** 41
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### p-cam
- **Name:** Patio Cam
- **Model:** PoE
- **Role:** 
- **Shape:** camera
- **Tags:** _none_
- **Layer:** layer2
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 85
- **Coverage Distance:** 406
- **Coverage Rotation:** 135
- **Coverage Color:** #f59e0b
- **Coverage Opacity:** 18
- **Coverage Animation Type:** sweep
- **Coverage Animate:** false
- **Coverage Border Color:** #f59e0b
- **Coverage Border Opacity:** 60
- **Position:** 2614, 1495
- **Size:** 38
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### p-lights
- **Name:** String Lights
- **Model:** Outdoor plug
- **Role:** 
- **Shape:** smart-plug
- **Tags:** lights
- **Layer:** layer1
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 2993, 1876
- **Size:** 41
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

### p-sprinkler
- **Name:** Sprinkler Zone 1
- **Model:** Wi Fi controller
- **Role:** 
- **Shape:** sprinkler
- **Tags:** _none_
- **Layer:** layer3
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Coverage Enabled:** true
- **Coverage Angle:** 180
- **Coverage Distance:** 271
- **Coverage Rotation:** 270
- **Coverage Color:** #06b6d4
- **Coverage Opacity:** 20
- **Coverage Animation Type:** spin
- **Coverage Animate:** true
- **Coverage Speed:** 6
- **Position:** 3426, 1672
- **Size:** 43
- **Styles:** `{"all":{"titleSize":30,"subSize":22}}`

## Connections

- hub --> lr-l1
  - **ID:** edge-ground-50
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- hub --> lr-l2
  - **ID:** edge-ground-51
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- hub --> lr-l3
  - **ID:** edge-ground-52
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- hub --> lr-motion
  - **ID:** edge-ground-53
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- hub --> lr-tv
  - **ID:** edge-ground-54
  - **Label:** 
  - **Color:** #38bdf8
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- hub --> lr-spk
  - **ID:** edge-ground-55
  - **Label:** 
  - **Color:** #38bdf8
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- hub --> k-plug
  - **ID:** edge-ground-56
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-plug --> k-lights
  - **ID:** edge-ground-57
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-plug --> k-leak
  - **ID:** edge-ground-58
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-lights --> k-smoke
  - **ID:** edge-ground-59
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- hub --> k-speaker
  - **ID:** edge-ground-60
  - **Label:** 
  - **Color:** #c084fc
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-speaker --> k-temp
  - **ID:** edge-ground-61
  - **Label:** 
  - **Color:** #c084fc
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-speaker --> o-blinds
  - **ID:** edge-ground-62
  - **Label:** 
  - **Color:** #c084fc
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-speaker --> o-air
  - **ID:** edge-ground-63
  - **Label:** 
  - **Color:** #c084fc
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-lights --> e-motion
  - **ID:** edge-ground-64
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- k-speaker --> e-lock
  - **ID:** edge-ground-65
  - **Label:** 
  - **Color:** #c084fc
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- e-lock --> e-bell
  - **ID:** edge-ground-66
  - **Label:** 
  - **Color:** #38bdf8
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- g-door --> g-ev
  - **ID:** edge-ground-67
  - **Label:** 
  - **Color:** #38bdf8
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- hub --> u-washer
  - **ID:** edge-ground-68
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- u-washer --> u-valve
  - **ID:** edge-ground-69
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- u-washer --> u-leak
  - **ID:** edge-ground-70
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- u-washer --> o-lamp
  - **ID:** edge-ground-71
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- o-lamp --> b-hum
  - **ID:** edge-ground-72
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- b-hum --> b-fan
  - **ID:** edge-ground-73
  - **Label:** 
  - **Color:** #84cc16
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

- u-leak --> u-valve
  - **ID:** edge-ground-74
  - **Label:** Leak closes valve
  - **Color:** #f59e0b
  - **Width:** 4.7
  - **Direction:** forward
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid
  - **Animate:** true
  - **Animation Style:** arrows
  - **Animation Speed:** 1.5

- e-bell --> lr-tv
  - **ID:** edge-ground-75
  - **Label:** Doorbell on TV
  - **Color:** #f59e0b
  - **Width:** 4.7
  - **Direction:** forward
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed
  - **Waypoints:** 2993,517 1233,517

- p-cam --> p-lights
  - **ID:** edge-ground-76
  - **Label:** 
  - **Color:** #38bdf8
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- p-lights --> p-sprinkler
  - **ID:** edge-ground-77
  - **Label:** 
  - **Color:** #38bdf8
  - **Width:** 3.5
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dashed

- p-cam --> g-cam
  - **ID:** edge-ground-78
  - **Label:** PoE to garage switch
  - **Color:** #3b82f6
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** solid

- u-vac --> u-dock
  - **ID:** edge-ground-79
  - **Label:** Docks here
  - **Color:** #f59e0b
  - **Width:** 4.7
  - **Direction:** none
  - **Routing:** straight
  - **Type:** main
  - **Line Style:** dotted

## Zones

### rect-ground-3
- **Position:** 204, 408
- **Size:** 1219 x 870
- **Color:** #3b82f6
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-6
- **Position:** 1423, 408
- **Size:** 1082 x 870
- **Color:** #f59e0b
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-9
- **Position:** 2505, 408
- **Size:** 610 x 870
- **Color:** #a855f7
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-12
- **Position:** 3115, 408
- **Size:** 609 x 870
- **Color:** #64748b
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-15
- **Position:** 204, 1278
- **Size:** 812 x 815
- **Color:** #14b8a6
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-18
- **Position:** 1016, 1278
- **Size:** 948 x 815
- **Color:** #06b6d4
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-21
- **Position:** 1964, 1278
- **Size:** 541 x 815
- **Color:** #ec4899
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-23
- **Position:** 2505, 1278
- **Size:** 1219 x 815
- **Color:** #22c55e
- **Style:** filled
- **Line Style:** solid
- **Border Width:** 2
- **Fill Opacity:** 0.1

### rect-ground-26
- **Position:** 204, 399
- **Size:** 2518 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-27
- **Position:** 2885, 399
- **Size:** 351 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-28
- **Position:** 3602, 399
- **Size:** 122 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-29
- **Position:** 195, 408
- **Size:** 19 x 1685
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-30
- **Position:** 204, 2084
- **Size:** 2301 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-31
- **Position:** 3714, 408
- **Size:** 19 x 870
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-32
- **Position:** 1413, 408
- **Size:** 19 x 353
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-33
- **Position:** 1413, 979
- **Size:** 19 x 299
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-34
- **Position:** 2496, 408
- **Size:** 19 x 517
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-35
- **Position:** 2496, 1060
- **Size:** 19 x 218
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-36
- **Position:** 3105, 408
- **Size:** 19 x 299
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-37
- **Position:** 3105, 843
- **Size:** 19 x 435
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-38
- **Position:** 204, 1268
- **Size:** 271 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-39
- **Position:** 597, 1268
- **Size:** 663 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-40
- **Position:** 1382, 1268
- **Size:** 772 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-41
- **Position:** 2262, 1268
- **Size:** 528 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-42
- **Position:** 2952, 1268
- **Size:** 772 x 19
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-43
- **Position:** 1007, 1278
- **Size:** 19 x 326
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-44
- **Position:** 1007, 1726
- **Size:** 19 x 367
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-45
- **Position:** 1955, 1278
- **Size:** 19 x 584
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-46
- **Position:** 1955, 1971
- **Size:** 19 x 122
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

### rect-ground-47
- **Position:** 2496, 1278
- **Size:** 19 x 815
- **Color:** #94a3b8
- **Style:** filled
- **Line Style:** wall
- **Border Width:** 1
- **Fill Opacity:** 0.5

## Text Labels

### text-ground-1
- **Position:** 150, 245
- **Content:** Maple House: Ground Floor
- **Font Size:** 60
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-2
- **Position:** 150, 310
- **Content:** Rooms are zones, devices sit where they are mounted, lines show the radio mesh
- **Font Size:** 26
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-4
- **Position:** 237, 471
- **Content:** Living Room
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-5
- **Position:** 237, 514
- **Content:** Movie scene, ceiling lights grouped
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-7
- **Position:** 1455, 471
- **Content:** Kitchen
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-8
- **Position:** 1455, 514
- **Content:** Leak and smoke protection
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-10
- **Position:** 2538, 471
- **Content:** Entry
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-11
- **Position:** 2538, 514
- **Content:** Front door
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-13
- **Position:** 3147, 471
- **Content:** Garage
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-14
- **Position:** 3147, 514
- **Content:** EV charging
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-16
- **Position:** 237, 1340
- **Content:** Utility
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-17
- **Position:** 237, 1384
- **Content:** Washer and water main
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-19
- **Position:** 1049, 1340
- **Content:** Office
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-20
- **Position:** 1049, 1384
- **Content:** Focus mode
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-22
- **Position:** 1996, 1340
- **Content:** Bath
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-24
- **Position:** 2538, 1340
- **Content:** Back Patio
- **Font Size:** 32
- **Color:** #e2e8f0
- **Font Weight:** bold
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-25
- **Position:** 2538, 1384
- **Content:** Outdoor, irrigation zone 1
- **Font Size:** 20
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** normal
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

### text-ground-49
- **Position:** 2939, 2243
- **Content:** Press play on the Robot Vacuum recording to watch the cleaning route
- **Font Size:** 24
- **Color:** #94a3b8
- **Font Weight:** normal
- **Font Style:** italic
- **Text Align:** start
- **Text Decoration:** none
- **Background Color:** #000000
- **Background Enabled:** false
- **Opacity:** 1

## Images

### img-ground-48
- **Position:** 3371.5, 150.5
- **Size:** 203 x 223
- **Name:** North arrow
- **Opacity:** 1
- **Border:** none
- **Shadow:** none
- **Source:** data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyMjAiIGhlaWdodD0iMjQwIiB2aWV3Qm94PSIwIDAgMjIwIDI0MCI+PHJlY3QgeD0iMiIgeT0iMiIgd2lkdGg9IjIxNiIgaGVpZ2h0PSIyMzYiIHJ4PSIxOCIgZmlsbD0iIzBmMTcyYSIgc3Ryb2tlPSIjMzM0MTU1IiBzdHJva2Utd2lkdGg9IjMiLz48Y2lyY2xlIGN4PSIxMTAiIGN5PSIxMzAiIHI9IjgwIiBmaWxsPSJub25lIiBzdHJva2U9IiM2NDc0OGIiIHN0cm9rZS13aWR0aD0iNCIvPjxwYXRoIGQ9Ik0xMTAgNTYgTDEzNCAxMzAgTDExMCAxMTggTDg2IDEzMCBaIiBmaWxsPSIjZjQzZjVlIi8+PHBhdGggZD0iTTExMCAyMDQgTDEzNCAxMzAgTDExMCAxNDIgTDg2IDEzMCBaIiBmaWxsPSIjOTRhM2I4Ii8+PHRleHQgeD0iMTEwIiB5PSI0NCIgZm9udC1mYW1pbHk9IlNlZ29lIFVJLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmIiBmb250LXNpemU9IjM0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZjFmNWY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIj5OPC90ZXh0Pjwvc3ZnPg==
- **Base Width:** 203
- **Base Height:** 223
- **Notes:**
  - The front door faces north onto Maple Street.

