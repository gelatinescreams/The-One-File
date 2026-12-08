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
        "hub",
        {
          "type": "icon",
          "library": "mdi",
          "name": "zigbee"
        },
        {
          "type": "icon",
          "library": "mdi",
          "name": "wifi"
        }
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
        "subSize": 22,
        "icon": {
          "library": "selfhst",
          "name": "home-assistant"
        }
      }
    },
    "lr-l1": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "ceiling-light"
        }
      }
    },
    "lr-l2": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "ceiling-light"
        }
      }
    },
    "lr-l3": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "ceiling-light"
        }
      }
    },
    "lr-tv": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "television"
        }
      }
    },
    "lr-spk": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "soundbar"
        }
      }
    },
    "lr-motion": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "motion-sensor"
        }
      }
    },
    "k-plug": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "coffee-maker"
        }
      }
    },
    "k-lights": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "lightbulb-group"
        }
      }
    },
    "k-smoke": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "smoke-detector"
        }
      }
    },
    "k-leak": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "water-alert"
        }
      }
    },
    "k-speaker": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "speaker"
        }
      }
    },
    "k-temp": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "fridge"
        }
      }
    },
    "e-bell": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "doorbell-video"
        }
      }
    },
    "e-lock": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "lock-smart"
        }
      }
    },
    "e-motion": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "motion-sensor"
        }
      }
    },
    "g-door": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "garage"
        }
      }
    },
    "g-ev": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "ev-station"
        }
      }
    },
    "g-cam": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "cctv"
        }
      }
    },
    "u-valve": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "valve"
        }
      }
    },
    "u-washer": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "washing-machine"
        }
      }
    },
    "u-leak": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "water-alert"
        }
      }
    },
    "u-vac": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "robot-vacuum"
        }
      }
    },
    "u-dock": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "home-import-outline"
        }
      }
    },
    "o-lamp": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "desk-lamp"
        }
      }
    },
    "o-blinds": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "blinds"
        }
      }
    },
    "o-air": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "air-filter"
        }
      }
    },
    "b-hum": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "water-percent"
        }
      }
    },
    "b-fan": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "fan"
        }
      }
    },
    "p-cam": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "cctv"
        }
      }
    },
    "p-lights": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "string-lights"
        }
      }
    },
    "p-sprinkler": {
      "all": {
        "titleSize": 30,
        "subSize": 22,
        "icon": {
          "library": "mdi",
          "name": "sprinkler-variant"
        }
      }
    }
  },
  "iconCache": {
    "selfhst-home-assistant": "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 512 512\" data-selfhst=\"home-assistant\"><path d=\"m512 473.3c0 17.6-14.4 32-32 32H32c-17.6 0-32-14.4-32-32v-192c0-17.6 10.2-42.2 22.6-54.6L233.4 16c12.4-12.4 32.8-12.4 45.2 0l210.8 210.8c12.4 12.4 22.6 37 22.6 54.6z\" fill=\"#f2f4f9\"/><path d=\"m489.4 226.7L278.6 16c-12.4-12.4-32.8-12.4-45.2 0L22.6 226.7C10.2 239.1 0 263.7 0 281.3v192c0 17.6 14.4 32 32 32h196.8l-86.7-86.7c-4.5 1.5-9.2 2.4-14.2 2.4-24.1 0-43.7-19.6-43.7-43.7s19.6-43.7 43.7-43.7 43.7 19.6 43.7 43.7c0 5-.9 9.7-2.4 14.2l67.5 67.5V211.8c-14.5-7.1-24.5-22-24.5-39.2 0-24.1 19.6-43.7 43.7-43.7s43.7 19.6 43.7 43.7c0 17.2-10 32.1-24.5 39.2v173.4l67.1-67.1c-1.3-4.2-2-8.6-2-13.2 0-24.1 19.6-43.7 43.7-43.7s43.7 19.6 43.7 43.7-19.6 43.7-43.7 43.7c-5.3 0-10.4-1-15.1-2.8l-93.7 93.7v65.9H480c17.6 0 32-14.4 32-32v-192c0-17.6-10.2-42.2-22.6-54.7\" fill=\"#18bcf2\"/></svg>",
    "mdi-ceiling-light": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-ceiling-light\" viewBox=\"0 0 24 24\"><path d=\"M8,9H11V4H13V9H16L20,17H4L8,9M14,18A2,2 0 0,1 12,20A2,2 0 0,1 10,18H14Z\"/></svg>",
    "mdi-television": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-television\" viewBox=\"0 0 24 24\"><path d=\"M21,17H3V5H21M21,3H3A2,2 0 0,0 1,5V17A2,2 0 0,0 3,19H8V21H16V19H21A2,2 0 0,0 23,17V5A2,2 0 0,0 21,3Z\"/></svg>",
    "mdi-soundbar": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-soundbar\" viewBox=\"0 0 24 24\"><path d=\"M4 8C2.9 8 2 8.9 2 10V14C2 15.11 2.9 16 4 16H20C21.11 16 22 15.11 22 14V10C22 8.9 21.11 8 20 8M9 10C10.11 10 11 10.9 11 12C11 13.11 10.11 14 9 14C7.9 14 7 13.11 7 12C7 10.9 7.9 10 9 10M15 10C16.11 10 17 10.9 17 12C17 13.11 16.11 14 15 14C13.9 14 13 13.11 13 12C13 10.9 13.9 10 15 10M5 11C5.55 11 6 11.45 6 12C6 12.55 5.55 13 5 13C4.45 13 4 12.55 4 12C4 11.45 4.45 11 5 11M9 11C8.45 11 8 11.45 8 12C8 12.55 8.45 13 9 13C9.55 13 10 12.55 10 12C10 11.45 9.55 11 9 11M15 11C14.45 11 14 11.45 14 12C14 12.55 14.45 13 15 13C15.55 13 16 12.55 16 12C16 11.45 15.55 11 15 11M19 11C19.55 11 20 11.45 20 12C20 12.55 19.55 13 19 13C18.45 13 18 12.55 18 12C18 11.45 18.45 11 19 11Z\"/></svg>",
    "mdi-motion-sensor": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-motion-sensor\" viewBox=\"0 0 24 24\"><path d=\"M10,0.2C9,0.2 8.2,1 8.2,2C8.2,3 9,3.8 10,3.8C11,3.8 11.8,3 11.8,2C11.8,1 11,0.2 10,0.2M15.67,1A7.33,7.33 0 0,0 23,8.33V7A6,6 0 0,1 17,1H15.67M18.33,1C18.33,3.58 20.42,5.67 23,5.67V4.33C21.16,4.33 19.67,2.84 19.67,1H18.33M21,1A2,2 0 0,0 23,3V1H21M7.92,4.03C7.75,4.03 7.58,4.06 7.42,4.11L2,5.8V11H3.8V7.33L5.91,6.67L2,22H3.8L6.67,13.89L9,17V22H10.8V15.59L8.31,11.05L9.04,8.18L10.12,10H15V8.2H11.38L9.38,4.87C9.08,4.37 8.54,4.03 7.92,4.03Z\"/></svg>",
    "mdi-coffee-maker": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-coffee-maker\" viewBox=\"0 0 24 24\"><path d=\"M18 6V4H20V2H6C4.9 2 4 2.9 4 4V20C4 21.1 4.9 22 6 22H20V20H15.97C17.2 19.09 18 17.64 18 16V11H8V16C8 17.64 8.81 19.09 10.03 20H6V4H8V6C8 6.55 8.45 7 9 7H17C17.55 7 18 6.55 18 6M13 8C13.55 8 14 8.45 14 9S13.55 10 13 10 12 9.55 12 9 12.45 8 13 8Z\"/></svg>",
    "mdi-lightbulb-group": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-lightbulb-group\" viewBox=\"0 0 24 24\"><path d=\"M15 14V16A1 1 0 0 1 14 17H10A1 1 0 0 1 9 16V14A5 5 0 1 1 15 14M14 18H10V19A1 1 0 0 0 11 20H13A1 1 0 0 0 14 19M7 19V18H5V19A1 1 0 0 0 6 20H7.17A2.93 2.93 0 0 1 7 19M5 10A6.79 6.79 0 0 1 5.68 7A4 4 0 0 0 4 14.45V16A1 1 0 0 0 5 17H7V14.88A6.92 6.92 0 0 1 5 10M17 18V19A2.93 2.93 0 0 1 16.83 20H18A1 1 0 0 0 19 19V18M18.32 7A6.79 6.79 0 0 1 19 10A6.92 6.92 0 0 1 17 14.88V17H19A1 1 0 0 0 20 16V14.45A4 4 0 0 0 18.32 7Z\"/></svg>",
    "mdi-smoke-detector": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-smoke-detector\" viewBox=\"0 0 24 24\"><path d=\"M12,18A6,6 0 0,0 18,12C18,8.68 15.31,6 12,6C8.68,6 6,8.68 6,12A6,6 0 0,0 12,18M19,3A2,2 0 0,1 21,5V19A2,2 0 0,1 19,21H5C3.89,21 3,20.1 3,19V5C3,3.89 3.89,3 5,3H19M8,12A4,4 0 0,1 12,8A4,4 0 0,1 16,12A4,4 0 0,1 12,16A4,4 0 0,1 8,12Z\"/></svg>",
    "mdi-water-alert": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-water-alert\" viewBox=\"0 0 24 24\"><path d=\"M10 3.25C10 3.25 16 10 16 14C16 17.31 13.31 20 10 20S4 17.31 4 14C4 10 10 3.25 10 3.25M20 7V13H18V7H20M18 17H20V15H18V17Z\"/></svg>",
    "mdi-speaker": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-speaker\" viewBox=\"0 0 24 24\"><path d=\"M12,12A3,3 0 0,0 9,15A3,3 0 0,0 12,18A3,3 0 0,0 15,15A3,3 0 0,0 12,12M12,20A5,5 0 0,1 7,15A5,5 0 0,1 12,10A5,5 0 0,1 17,15A5,5 0 0,1 12,20M12,4A2,2 0 0,1 14,6A2,2 0 0,1 12,8C10.89,8 10,7.1 10,6C10,4.89 10.89,4 12,4M17,2H7C5.89,2 5,2.89 5,4V20A2,2 0 0,0 7,22H17A2,2 0 0,0 19,20V4C19,2.89 18.1,2 17,2Z\"/></svg>",
    "mdi-fridge": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-fridge\" viewBox=\"0 0 24 24\"><path d=\"M7,2H17A2,2 0 0,1 19,4V9H5V4A2,2 0 0,1 7,2M19,19A2,2 0 0,1 17,21V22H15V21H9V22H7V21A2,2 0 0,1 5,19V10H19V19M8,5V7H10V5H8M8,12V15H10V12H8Z\"/></svg>",
    "mdi-doorbell-video": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-doorbell-video\" viewBox=\"0 0 24 24\"><path d=\"M14 15C14 16.11 13.11 17 12 17S10 16.11 10 15 10.9 13 12 13 14 13.9 14 15M18 4V20C18 21.1 17.11 22 16 22H8C6.9 22 6 21.11 6 20V4C6 2.9 6.9 2 8 2H16C17.11 2 18 2.9 18 4M10.5 7C10.5 7.83 11.17 8.5 12 8.5S13.5 7.83 13.5 7 12.83 5.5 12 5.5 10.5 6.17 10.5 7M16 10H8V20H16V10Z\"/></svg>",
    "mdi-lock-smart": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-lock-smart\" viewBox=\"0 0 24 24\"><path d=\"M12,2A6,6 0 0,0 6,8V16A6,6 0 0,0 12,22A6,6 0 0,0 18,16V8A6,6 0 0,0 12,2M8,6H10V8H8V6M11,6H13V8H11V6M14,6H16V8H14V6M8,9H10V11H8V9M11,9H13V11H11V9M14,9H16V11H14V9M8,12H10V14H8V12M11,12H13V14H11V12M14,12H16V14H14V12M12,16A2,2 0 0,1 14,18A2,2 0 0,1 12,20A2,2 0 0,1 10,18A2,2 0 0,1 12,16Z\"/></svg>",
    "mdi-garage": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-garage\" viewBox=\"0 0 24 24\"><path d=\"M19,20H17V11H7V20H5V9L12,5L19,9V20M8,12H16V14H8V12M8,15H16V17H8V15M16,18V20H8V18H16Z\"/></svg>",
    "mdi-ev-station": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-ev-station\" viewBox=\"0 0 24 24\"><path d=\"M19.77,7.23L19.78,7.22L16.06,3.5L15,4.56L17.11,6.67C16.17,7.03 15.5,7.93 15.5,9A2.5,2.5 0 0,0 18,11.5C18.36,11.5 18.69,11.42 19,11.29V18.5A1,1 0 0,1 18,19.5A1,1 0 0,1 17,18.5V14A2,2 0 0,0 15,12H14V5A2,2 0 0,0 12,3H6A2,2 0 0,0 4,5V21H14V13.5H15.5V18.5A2.5,2.5 0 0,0 18,21A2.5,2.5 0 0,0 20.5,18.5V9C20.5,8.31 20.22,7.68 19.77,7.23M18,10A1,1 0 0,1 17,9A1,1 0 0,1 18,8A1,1 0 0,1 19,9A1,1 0 0,1 18,10M8,18V13.5H6L10,6V11H12L8,18Z\"/></svg>",
    "mdi-cctv": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-cctv\" viewBox=\"0 0 24 24\"><path d=\"M6.03 12.03L8.03 15.5L5.5 18.68L2 12.62L6.03 12.03M17 18V15.29C17.88 14.9 18.5 14.03 18.5 13C18.5 12.43 18.3 11.9 17.97 11.5L19.94 10.35C20.95 9.76 21.3 8.47 20.71 7.46L19.33 5.06C18.74 4.05 17.45 3.7 16.44 4.28L8.31 9C7.36 9.53 7.03 10.75 7.58 11.71L9.08 14.31C9.63 15.26 10.86 15.59 11.81 15.04L13.69 13.96C13.94 14.55 14.41 15.03 15 15.29V18C15 19.1 15.9 20 17 20H22V18H17Z\"/></svg>",
    "mdi-valve": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-valve\" viewBox=\"0 0 24 24\"><path d=\"M4 22H2V2H4M22 2H20V22H22M17.24 5.34L13.24 9.34A3 3 0 0 0 9.24 13.34L5.24 17.34L6.66 18.76L10.66 14.76A3 3 0 0 0 14.66 10.76L18.66 6.76Z\"/></svg>",
    "mdi-washing-machine": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-washing-machine\" viewBox=\"0 0 24 24\"><path d=\"M14.83,11.17C16.39,12.73 16.39,15.27 14.83,16.83C13.27,18.39 10.73,18.39 9.17,16.83L14.83,11.17M6,2H18A2,2 0 0,1 20,4V20A2,2 0 0,1 18,22H6A2,2 0 0,1 4,20V4A2,2 0 0,1 6,2M7,4A1,1 0 0,0 6,5A1,1 0 0,0 7,6A1,1 0 0,0 8,5A1,1 0 0,0 7,4M10,4A1,1 0 0,0 9,5A1,1 0 0,0 10,6A1,1 0 0,0 11,5A1,1 0 0,0 10,4M12,8A6,6 0 0,0 6,14A6,6 0 0,0 12,20A6,6 0 0,0 18,14A6,6 0 0,0 12,8Z\"/></svg>",
    "mdi-robot-vacuum": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-robot-vacuum\" viewBox=\"0 0 24 24\"><path d=\"M12,2C14.65,2 17.19,3.06 19.07,4.93L17.65,6.35C16.15,4.85 14.12,4 12,4C9.88,4 7.84,4.84 6.35,6.35L4.93,4.93C6.81,3.06 9.35,2 12,2M3.66,6.5L5.11,7.94C4.39,9.17 4,10.57 4,12A8,8 0 0,0 12,20A8,8 0 0,0 20,12C20,10.57 19.61,9.17 18.88,7.94L20.34,6.5C21.42,8.12 22,10.04 22,12A10,10 0 0,1 12,22A10,10 0 0,1 2,12C2,10.04 2.58,8.12 3.66,6.5M12,6A6,6 0 0,1 18,12C18,13.59 17.37,15.12 16.24,16.24L14.83,14.83C14.08,15.58 13.06,16 12,16C10.94,16 9.92,15.58 9.17,14.83L7.76,16.24C6.63,15.12 6,13.59 6,12A6,6 0 0,1 12,6M12,8A1,1 0 0,0 11,9A1,1 0 0,0 12,10A1,1 0 0,0 13,9A1,1 0 0,0 12,8Z\"/></svg>",
    "mdi-home-import-outline": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-home-import-outline\" viewBox=\"0 0 24 24\"><path d=\"M15 13L11 17V14H2V12H11V9L15 13M5 20V16H7V18H17V10.19L12 5.69L7.21 10H4.22L12 3L22 12H19V20H5Z\"/></svg>",
    "mdi-desk-lamp": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-desk-lamp\" viewBox=\"0 0 24 24\"><path d=\"M10.85,2L9.18,4.5L10.32,5.25L7.14,10C7.1,10 7.05,10 7,10A2,2 0 0,0 5,12C5,12.94 5.66,13.75 6.58,13.95L10.62,20H7V22H17V20H13L8.53,13.28C8.83,12.92 9,12.47 9,12C9,11.7 8.93,11.4 8.8,11.13L12,6.37C11.78,8.05 12.75,9.89 14.45,11L18.89,4.37C17.2,3.24 15.12,3.04 13.65,3.87L10.85,2M18.33,7L16.67,9.5C17.35,9.95 18.29,9.77 18.75,9.08C19.21,8.39 19,7.46 18.33,7Z\"/></svg>",
    "mdi-blinds": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-blinds\" viewBox=\"0 0 24 24\"><path d=\"M3,2H21A1,1 0 0,1 22,3V5A1,1 0 0,1 21,6H20V13A1,1 0 0,1 19,14H13V16.17C14.17,16.58 15,17.69 15,19A3,3 0 0,1 12,22A3,3 0 0,1 9,19C9,17.69 9.83,16.58 11,16.17V14H5A1,1 0 0,1 4,13V6H3A1,1 0 0,1 2,5V3A1,1 0 0,1 3,2M12,18A1,1 0 0,0 11,19A1,1 0 0,0 12,20A1,1 0 0,0 13,19A1,1 0 0,0 12,18Z\"/></svg>",
    "mdi-air-filter": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-air-filter\" viewBox=\"0 0 24 24\"><path d=\"M19,18.31V20A2,2 0 0,1 17,22H7A2,2 0 0,1 5,20V16.3C4.54,16.12 3.95,16 3,16A1,1 0 0,1 2,15A1,1 0 0,1 3,14C3.82,14 4.47,14.08 5,14.21V12.3C4.54,12.12 3.95,12 3,12A1,1 0 0,1 2,11A1,1 0 0,1 3,10C3.82,10 4.47,10.08 5,10.21V8.3C4.54,8.12 3.95,8 3,8A1,1 0 0,1 2,7A1,1 0 0,1 3,6C3.82,6 4.47,6.08 5,6.21V4A2,2 0 0,1 7,2H17A2,2 0 0,1 19,4V6.16C20.78,6.47 21.54,7.13 21.71,7.29C22.1,7.68 22.1,8.32 21.71,8.71C21.32,9.1 20.8,9.09 20.29,8.71V8.71C20.29,8.71 19.25,8 17,8C15.74,8 14.91,8.41 13.95,8.9C12.91,9.41 11.74,10 10,10C9.64,10 9.31,10 9,9.96V7.95C9.3,8 9.63,8 10,8C11.26,8 12.09,7.59 13.05,7.11C14.09,6.59 15.27,6 17,6V4H7V20H17V18C18.5,18 18.97,18.29 19,18.31M17,10C15.27,10 14.09,10.59 13.05,11.11C12.09,11.59 11.26,12 10,12C9.63,12 9.3,12 9,11.95V13.96C9.31,14 9.64,14 10,14C11.74,14 12.91,13.41 13.95,12.9C14.91,12.42 15.74,12 17,12C19.25,12 20.29,12.71 20.29,12.71V12.71C20.8,13.1 21.32,13.1 21.71,12.71C22.1,12.32 22.1,11.69 21.71,11.29C21.5,11.08 20.25,10 17,10M17,14C15.27,14 14.09,14.59 13.05,15.11C12.09,15.59 11.26,16 10,16C9.63,16 9.3,16 9,15.95V17.96C9.31,18 9.64,18 10,18C11.74,18 12.91,17.41 13.95,16.9C14.91,16.42 15.74,16 17,16C19.25,16 20.29,16.71 20.29,16.71V16.71C20.8,17.1 21.32,17.1 21.71,16.71C22.1,16.32 22.1,15.69 21.71,15.29C21.5,15.08 20.25,14 17,14Z\"/></svg>",
    "mdi-water-percent": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-water-percent\" viewBox=\"0 0 24 24\"><path d=\"M12,3.25C12,3.25 6,10 6,14C6,17.32 8.69,20 12,20A6,6 0 0,0 18,14C18,10 12,3.25 12,3.25M14.47,9.97L15.53,11.03L9.53,17.03L8.47,15.97M9.75,10A1.25,1.25 0 0,1 11,11.25A1.25,1.25 0 0,1 9.75,12.5A1.25,1.25 0 0,1 8.5,11.25A1.25,1.25 0 0,1 9.75,10M14.25,14.5A1.25,1.25 0 0,1 15.5,15.75A1.25,1.25 0 0,1 14.25,17A1.25,1.25 0 0,1 13,15.75A1.25,1.25 0 0,1 14.25,14.5Z\"/></svg>",
    "mdi-fan": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-fan\" viewBox=\"0 0 24 24\"><path d=\"M12,11A1,1 0 0,0 11,12A1,1 0 0,0 12,13A1,1 0 0,0 13,12A1,1 0 0,0 12,11M12.5,2C17,2 17.11,5.57 14.75,6.75C13.76,7.24 13.32,8.29 13.13,9.22C13.61,9.42 14.03,9.73 14.35,10.13C18.05,8.13 22.03,8.92 22.03,12.5C22.03,17 18.46,17.1 17.28,14.73C16.78,13.74 15.72,13.3 14.79,13.11C14.59,13.59 14.28,14 13.88,14.34C15.87,18.03 15.08,22 11.5,22C7,22 6.91,18.42 9.27,17.24C10.25,16.75 10.69,15.71 10.89,14.79C10.4,14.59 9.97,14.27 9.65,13.87C5.96,15.85 2,15.07 2,11.5C2,7 5.56,6.89 6.74,9.26C7.24,10.25 8.29,10.68 9.22,10.87C9.41,10.39 9.73,9.97 10.14,9.65C8.15,5.96 8.94,2 12.5,2Z\"/></svg>",
    "mdi-string-lights": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-string-lights\" viewBox=\"0 0 24 24\"><path d=\"M22.56 11.39C22.36 10.59 21.82 9.85 21.05 9.44L20.63 7.74C21.11 7.58 21.57 7.41 22 7.23V5C20 6.07 16.53 7.03 12 7.03S4 6.07 2 5V7.23C2.43 7.41 2.89 7.58 3.37 7.74L2.95 9.44C2.18 9.85 1.64 10.59 1.44 11.39C.905 13.57 .385 17.31 2.92 17.93C4 18.2 6 17.89 7.27 12.82C7.46 12 7.33 11.12 6.84 10.39L7.26 8.67C8.14 8.81 9.05 8.9 10 8.96V10.74C9.35 11.33 9 12.17 9 13C9 15.24 9.39 19 12 19C13.12 19 15 18.22 15 13C15 12.17 14.65 11.33 14 10.74V8.96C14.95 8.9 15.86 8.81 16.74 8.67L17.16 10.39C16.67 11.12 16.54 12 16.73 12.82C18 17.89 20 18.2 21.08 17.93C23.61 17.31 23.09 13.57 22.56 11.39M5.81 12.47C5.81 12.47 4.74 16.84 3.28 16.5C1.82 16.12 2.9 11.75 2.9 11.75S3.26 10.29 4.71 10.65 5.81 12.47 5.81 12.47M12 17.5C10.5 17.5 10.5 13 10.5 13S10.5 11.5 12 11.5 13.5 13 13.5 13 13.5 17.5 12 17.5M20.72 16.5C19.27 16.84 18.19 12.47 18.19 12.47S17.83 11 19.29 10.65 21.1 11.75 21.1 11.75 22.18 16.12 20.72 16.5Z\"/></svg>",
    "mdi-sprinkler-variant": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-sprinkler-variant\" viewBox=\"0 0 24 24\"><path d=\"M10 10H14V22H10V10M7 9H9V7H7V9M4 8H6V6H4V8M4 11H6V9H4V11M1 13H3V11H1V13M1 7H3V5H1V7M1 10H3V8H1V10M18 11H20V9H18V11M21 10H23V8H21V10M21 5V7H23V5H21M21 13H23V11H21V13M15 9H17V7H15V9M18 8H20V6H18V8M10 7H10.33L11 9H13L13.67 7H14V6H10V7Z\"/></svg>",
    "mdi-zigbee": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-zigbee\" viewBox=\"0 0 24 24\"><path d=\"M4.06,6.15C3.97,6.17 3.88,6.22 3.8,6.28C2.66,7.9 2,9.87 2,12A10,10 0 0,0 12,22C15,22 17.68,20.68 19.5,18.6L17,18.85C14.25,19.15 11.45,19.19 8.66,18.96C7.95,18.94 7.24,18.76 6.59,18.45C5.73,18.06 5.15,17.23 5.07,16.29C5.06,16.13 5.12,16 5.23,15.87L7.42,13.6L15.03,5.7V5.6H10.84C8.57,5.64 6.31,5.82 4.06,6.15M20.17,17.5C20.26,17.47 20.35,17.44 20.43,17.39C21.42,15.83 22,14 22,12A10,10 0 0,0 12,2C9.22,2 6.7,3.13 4.89,4.97H5.17C8.28,4.57 11.43,4.47 14.56,4.65C15.5,4.64 16.45,4.82 17.33,5.17C18.25,5.53 18.89,6.38 19,7.37C19,7.53 18.93,7.7 18.82,7.82L9.71,17.19L9,17.95V18.06H13.14C15.5,18 17.84,17.81 20.17,17.5Z\"/></svg>",
    "mdi-wifi": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-wifi\" viewBox=\"0 0 24 24\"><path d=\"M12,21L15.6,16.2C14.6,15.45 13.35,15 12,15C10.65,15 9.4,15.45 8.4,16.2L12,21M12,3C7.95,3 4.21,4.34 1.2,6.6L3,9C5.5,7.12 8.62,6 12,6C15.38,6 18.5,7.12 21,9L22.8,6.6C19.79,4.34 16.05,3 12,3M12,9C9.3,9 6.81,9.89 4.8,11.4L6.6,13.8C8.1,12.67 9.97,12 12,12C14.03,12 15.9,12.67 17.4,13.8L19.2,11.4C17.19,9.89 14.7,9 12,9Z\"/></svg>",
    "mdi-thermostat": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-thermostat\" viewBox=\"0 0 24 24\"><path d=\"M16.95,16.95L14.83,14.83C15.55,14.1 16,13.1 16,12C16,11.26 15.79,10.57 15.43,10L17.6,7.81C18.5,9 19,10.43 19,12C19,13.93 18.22,15.68 16.95,16.95M12,5C13.57,5 15,5.5 16.19,6.4L14,8.56C13.43,8.21 12.74,8 12,8A4,4 0 0,0 8,12C8,13.1 8.45,14.1 9.17,14.83L7.05,16.95C5.78,15.68 5,13.93 5,12A7,7 0 0,1 12,5M12,2A10,10 0 0,0 2,12A10,10 0 0,0 12,22A10,10 0 0,0 22,12C22,6.47 17.5,2 12,2Z\"/></svg>",
    "mdi-router-wireless": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-router-wireless\" viewBox=\"0 0 24 24\"><path d=\"M20.2,5.9L21,5.1C19.6,3.7 17.8,3 16,3C14.2,3 12.4,3.7 11,5.1L11.8,5.9C13,4.8 14.5,4.2 16,4.2C17.5,4.2 19,4.8 20.2,5.9M19.3,6.7C18.4,5.8 17.2,5.3 16,5.3C14.8,5.3 13.6,5.8 12.7,6.7L13.5,7.5C14.2,6.8 15.1,6.5 16,6.5C16.9,6.5 17.8,6.8 18.5,7.5L19.3,6.7M19,13H17V9H15V13H5A2,2 0 0,0 3,15V19A2,2 0 0,0 5,21H19A2,2 0 0,0 21,19V15A2,2 0 0,0 19,13M8,18H6V16H8V18M11.5,18H9.5V16H11.5V18M15,18H13V16H15V18Z\"/></svg>",
    "mdi-lamp": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-lamp\" viewBox=\"0 0 24 24\"><path d=\"M8,2H16L20,14H4L8,2M11,15H13V20H18V22H6V20H11V15Z\"/></svg>",
    "mdi-thermometer": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-thermometer\" viewBox=\"0 0 24 24\"><path d=\"M15 13V5A3 3 0 0 0 9 5V13A5 5 0 1 0 15 13M12 4A1 1 0 0 1 13 5V8H11V5A1 1 0 0 1 12 4Z\"/></svg>",
    "mdi-lightbulb-night": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-lightbulb-night\" viewBox=\"0 0 24 24\"><path d=\"M6 21C6 21.55 6.45 22 7 22H11C11.55 22 12 21.55 12 21V20H6V21M13 16.32V17C13 17.55 12.55 18 12 18H6C5.45 18 5 17.55 5 17V14.74C3.19 13.47 2 11.38 2 9C2 5.13 5.13 2 9 2C10.65 2 12.16 2.57 13.35 3.5C10.8 4.57 9 7.07 9 10C9 12.79 10.64 15.19 13 16.32M20.92 9.94L19.5 9.03L18.1 10L18.5 8.35L17.17 7.32L18.85 7.21L19.41 5.6L20.04 7.18L21.72 7.22L20.42 8.3L20.92 9.94M19.39 13C17.5 15.27 14.03 15.19 12.22 12.95C10 10.13 11.56 6 15 5.34C15.34 5.29 15.64 5.63 15.5 5.97C15.05 7.25 15.12 8.71 15.85 9.97C16.58 11.24 17.79 12.03 19.12 12.25C19.47 12.3 19.62 12.74 19.39 13Z\"/></svg>",
    "mdi-window-closed-variant": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-window-closed-variant\" viewBox=\"0 0 24 24\"><path d=\"M21 20V2H3V20H1V23H23V20M19 4V11H13V4M5 4H11V11H5M5 20V13H11V20M13 20V13H19V20Z\"/></svg>",
    "mdi-radiator": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-radiator\" viewBox=\"0 0 24 24\"><path d=\"M7.95,3L6.53,5.19L7.95,7.4H7.94L5.95,10.5L4.22,9.6L5.64,7.39L4.22,5.19L6.22,2.09L7.95,3M13.95,2.89L12.53,5.1L13.95,7.3L13.94,7.31L11.95,10.4L10.22,9.5L11.64,7.3L10.22,5.1L12.22,2L13.95,2.89M20,2.89L18.56,5.1L20,7.3V7.31L18,10.4L16.25,9.5L17.67,7.3L16.25,5.1L18.25,2L20,2.89M2,22V14A2,2 0 0,1 4,12H20A2,2 0 0,1 22,14V22H20V20H4V22H2M6,14A1,1 0 0,0 5,15V17A1,1 0 0,0 6,18A1,1 0 0,0 7,17V15A1,1 0 0,0 6,14M10,14A1,1 0 0,0 9,15V17A1,1 0 0,0 10,18A1,1 0 0,0 11,17V15A1,1 0 0,0 10,14M14,14A1,1 0 0,0 13,15V17A1,1 0 0,0 14,18A1,1 0 0,0 15,17V15A1,1 0 0,0 14,14M18,14A1,1 0 0,0 17,15V17A1,1 0 0,0 18,18A1,1 0 0,0 19,17V15A1,1 0 0,0 18,14Z\"/></svg>",
    "mdi-stairs": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-stairs\" viewBox=\"0 0 24 24\"><path d=\"M15,5V9H11V13H7V17H3V20H10V16H14V12H18V8H22V5H15Z\"/></svg>",
    "mdi-weather-partly-rainy": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-weather-partly-rainy\" viewBox=\"0 0 24 24\"><path d=\"M12.75,4.47C15.1,5.5 16.35,8.03 15.92,10.46C17.19,11.56 18,13.19 18,15V15.17C18.31,15.06 18.65,15 19,15A3,3 0 0,1 22,18A3,3 0 0,1 19,21H17C17,21 16,21 16,20C16,19 17,19 17,19H19A1,1 0 0,0 20,18A1,1 0 0,0 19,17H16V15A4,4 0 0,0 12,11A4,4 0 0,0 8,15H6A2,2 0 0,0 4,17A2,2 0 0,0 6,19H7C7,19 8,19 8,20C8,21 7,21 7,21H6A4,4 0 0,1 2,17A4,4 0 0,1 6,13H6.27C5,11.45 4.6,9.24 5.5,7.25C6.72,4.5 9.97,3.24 12.75,4.47M11.93,6.3C10.16,5.5 8.09,6.31 7.31,8.07C6.85,9.09 6.93,10.22 7.41,11.13C8.5,9.83 10.16,9 12,9C12.7,9 13.38,9.12 14,9.34C13.94,8.06 13.18,6.86 11.93,6.3M13.55,2.63C13,2.4 12.45,2.23 11.88,2.12L14.37,0.82L15.27,3.71C14.76,3.29 14.19,2.93 13.55,2.63M6.09,3.44C5.6,3.79 5.17,4.19 4.8,4.63L4.91,1.82L7.87,2.5C7.25,2.71 6.65,3.03 6.09,3.44M18,8.71C17.91,8.12 17.78,7.55 17.59,7L19.97,8.5L17.92,10.73C18.03,10.08 18.05,9.4 18,8.71M3.04,10.3C3.11,10.9 3.25,11.47 3.43,12L1.06,10.5L3.1,8.28C3,8.93 2.97,9.61 3.04,10.3M12,18.91C12.59,19.82 13,20.63 13,21A1,1 0 0,1 12,22A1,1 0 0,1 11,21C11,20.63 11.41,19.82 12,18.91M12,15.62C12,15.62 9,19 9,21A3,3 0 0,0 12,24A3,3 0 0,0 15,21C15,19 12,15.62 12,15.62Z\"/></svg>",
    "mdi-sprinkler": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-sprinkler\" viewBox=\"0 0 24 24\"><path d=\"M11 7H13V9H11V7M5 22H9V10H5V22M14 11H16V9H14V11M17 10H19V8H17V10M17 5V7H19V5H17M14 8H16V6H14V8M17 13H19V11H17V13M5 7H5.33L6 9H8L8.67 7H9V6H5V7Z\"/></svg>",
    "mdi-access-point": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-access-point\" viewBox=\"0 0 24 24\"><path d=\"M4.93,4.93C3.12,6.74 2,9.24 2,12C2,14.76 3.12,17.26 4.93,19.07L6.34,17.66C4.89,16.22 4,14.22 4,12C4,9.79 4.89,7.78 6.34,6.34L4.93,4.93M19.07,4.93L17.66,6.34C19.11,7.78 20,9.79 20,12C20,14.22 19.11,16.22 17.66,17.66L19.07,19.07C20.88,17.26 22,14.76 22,12C22,9.24 20.88,6.74 19.07,4.93M7.76,7.76C6.67,8.85 6,10.35 6,12C6,13.65 6.67,15.15 7.76,16.24L9.17,14.83C8.45,14.11 8,13.11 8,12C8,10.89 8.45,9.89 9.17,9.17L7.76,7.76M16.24,7.76L14.83,9.17C15.55,9.89 16,10.89 16,12C16,13.11 15.55,14.11 14.83,14.83L16.24,16.24C17.33,15.15 18,13.65 18,12C18,10.35 17.33,8.85 16.24,7.76M12,10A2,2 0 0,0 10,12A2,2 0 0,0 12,14A2,2 0 0,0 14,12A2,2 0 0,0 12,10Z\"/></svg>",
    "mdi-outdoor-lamp": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-outdoor-lamp\" viewBox=\"0 0 24 24\"><path d=\"M15 22H13C11.9 22 11 21.1 11 20V15H17V20C17 21.1 16.1 22 15 22M7 14H21L15 9.71V6C15 4.39 13.94 2 11 2S7 4.39 7 6C7 6.45 6.81 7 6 7H5V3H3V12H5V9H6C8.2 9 9 7.21 9 6C9 5.67 9.1 4 11 4C12.83 4 13 5.54 13 6V9.71L7 14Z\"/></svg>",
    "mdi-heat-pump": "<svg xmlns=\"http://www.w3.org/2000/svg\" id=\"mdi-heat-pump\" viewBox=\"0 0 24 24\"><path d=\"M19 3H5C3.9 3 3 3.9 3 5V19C3 20.1 3.9 21 5 21H19C20.1 21 21 20.1 21 19V5C21 3.9 20.1 3 19 3M12.75 7.08C13.57 7.2 14.32 7.5 14.95 8L12.75 10.19V7.08M11.25 7.08V10.19L9.05 8C9.68 7.5 10.43 7.2 11.25 7.08M8 9.05L10.19 11.25H7.08C7.2 10.43 7.5 9.68 8 9.05M7.08 12.75H10.19L8 14.95C7.5 14.32 7.2 13.57 7.08 12.75M11.25 16.92C10.43 16.8 9.68 16.5 9.05 16L11.25 13.81V16.92M12 13C11.45 13 11 12.55 11 12S11.45 11 12 11 13 11.45 13 12 12.55 13 12 13M12.75 16.92V13.81L14.95 16C14.32 16.5 13.57 16.8 12.75 16.92M16 14.95L13.81 12.75H16.92C16.8 13.57 16.5 14.32 16 14.95M13.81 11.25L16 9.05C16.5 9.69 16.8 10.44 16.92 11.25H13.81Z\"/></svg>"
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
      "layer1": "Lighting",
      "layer2": "Security",
      "layer3": "Climate",
      "layer4": "Media"
    },
    "markDuplicateIps": false,
    "showHostedOnLinks": true,
    "mappingMode": "smarthome",
    "autoPingEnabled": false,
    "autoPingInterval": 60,
    "canvasTemplate": "blueprint"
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
            "hub",
            {
              "type": "icon",
              "library": "mdi",
              "name": "zigbee"
            },
            {
              "type": "icon",
              "library": "mdi",
              "name": "wifi"
            }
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
            "subSize": 22,
            "icon": {
              "library": "selfhst",
              "name": "home-assistant"
            }
          }
        },
        "lr-l1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "ceiling-light"
            }
          }
        },
        "lr-l2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "ceiling-light"
            }
          }
        },
        "lr-l3": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "ceiling-light"
            }
          }
        },
        "lr-tv": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "television"
            }
          }
        },
        "lr-spk": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "soundbar"
            }
          }
        },
        "lr-motion": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "motion-sensor"
            }
          }
        },
        "k-plug": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "coffee-maker"
            }
          }
        },
        "k-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "lightbulb-group"
            }
          }
        },
        "k-smoke": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "smoke-detector"
            }
          }
        },
        "k-leak": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "water-alert"
            }
          }
        },
        "k-speaker": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "speaker"
            }
          }
        },
        "k-temp": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "fridge"
            }
          }
        },
        "e-bell": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "doorbell-video"
            }
          }
        },
        "e-lock": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "lock-smart"
            }
          }
        },
        "e-motion": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "motion-sensor"
            }
          }
        },
        "g-door": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "garage"
            }
          }
        },
        "g-ev": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "ev-station"
            }
          }
        },
        "g-cam": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "u-valve": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "valve"
            }
          }
        },
        "u-washer": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "washing-machine"
            }
          }
        },
        "u-leak": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "water-alert"
            }
          }
        },
        "u-vac": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "robot-vacuum"
            }
          }
        },
        "u-dock": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "home-import-outline"
            }
          }
        },
        "o-lamp": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "desk-lamp"
            }
          }
        },
        "o-blinds": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "blinds"
            }
          }
        },
        "o-air": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "air-filter"
            }
          }
        },
        "b-hum": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "water-percent"
            }
          }
        },
        "b-fan": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "fan"
            }
          }
        },
        "p-cam": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "p-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "string-lights"
            }
          }
        },
        "p-sprinkler": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "sprinkler-variant"
            }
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
          "layer1": "Lighting",
          "layer2": "Security",
          "layer3": "Climate",
          "layer4": "Media"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "smarthome",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "blueprint"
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
            "climate",
            {
              "type": "icon",
              "library": "mdi",
              "name": "heat-pump"
            }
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
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "thermostat"
            }
          }
        },
        "up-router": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "router-wireless"
            }
          }
        },
        "pb-lamp1": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "lamp"
            }
          }
        },
        "pb-lamp2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "lamp"
            }
          }
        },
        "pb-blinds": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "blinds"
            }
          }
        },
        "pb-temp": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "thermometer"
            }
          }
        },
        "pb-smoke": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "smoke-detector"
            }
          }
        },
        "kr-night": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "lightbulb-night"
            }
          }
        },
        "kr-speaker": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "speaker"
            }
          }
        },
        "kr-window": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "window-closed-variant"
            }
          }
        },
        "gr-plug": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "radiator"
            }
          }
        },
        "gr-window": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "window-closed-variant"
            }
          }
        },
        "ba-fan": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "fan"
            }
          }
        },
        "ba-hum": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "water-percent"
            }
          }
        },
        "la-motion": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "motion-sensor"
            }
          }
        },
        "la-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "stairs"
            }
          }
        },
        "gd-weather": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "weather-partly-rainy"
            }
          }
        },
        "gd-sprk2": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "sprinkler"
            }
          }
        },
        "gd-sprk3": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "sprinkler-variant"
            }
          }
        },
        "gd-shedcam": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "cctv"
            }
          }
        },
        "gd-ap": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "access-point"
            }
          }
        },
        "gd-lights": {
          "all": {
            "titleSize": 30,
            "subSize": 22,
            "icon": {
              "library": "mdi",
              "name": "outdoor-lamp"
            }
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
          "layer1": "Lighting",
          "layer2": "Security",
          "layer3": "Climate",
          "layer4": "Media"
        },
        "markDuplicateIps": false,
        "showHostedOnLinks": true,
        "mappingMode": "smarthome",
        "autoPingEnabled": false,
        "autoPingInterval": 60,
        "canvasTemplate": "blueprint"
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
      "data": "ENCRYPTED:{\"v\":2,\"kdf\":\"PBKDF2-SHA256\",\"iter\":600000,\"salt\":\"Kb5r29oR4w+x6exOJG1Cqg==\",\"iv\":\"+0oMLNhnAAsXHLvb\",\"ct\":\"D0u9tsdTENJDV9X1QRy5uCDh7MHgmH93k9BZAq/v1lGlyx2hzcVsDj10AWz2I/PrUXB3Qnb4xx7m+E8jN+gEp4Wc8620wF1szYmJWtn3GSfOl0KzKU79gzeelw8s+HsRWAu5/x0688ARkB7BOwhBpb2Ie81R0gmtZqDwckl/FIjVNlb/MqAmMjOSFo1zdGSRkM9HL3MyzkUZWdroHW07LdWBViTItdpJnhWpYqyASRGLfbtQKTAMRd+l9OxWELutjtdcQkPF8aJrLAIeW6A++KtljpkchuZogTHWxMBsDVeYZ7DbnUyTBIxlJUaDWDnv4IcsWOwS1RJpp6CrK0M/IMp78M3wpVYFK4AQF0KbF/Kv3TM7fWQ/zI0WJuvHdzBSjmFoI4LSz07IqoIb0TXAS/iQmHPBkW6Qd8lfg9CIg3go/4QSNM0Tg9jJ3NoyHOsMI9aQU5DR5rF+T0XSrouv/cC6FE9eKRwrTcaMoSXgwQCyohpJB63IUxKPQYeoLlCqBVEUBB+xy3Eic7lrHHgXlFl62POkPW5CkPIhDH2WvRAcWA6uQqICJxl+qrxVKtN6Ij+2F7xv6IQfv/dTM1GuLCHAlKS1QBGgGH8flZXfeGksjVwXiwzeYQEqIAIcAO86U4qSyA==\"}"
    }
  },
  "auditLog": [
    {
      "timestamp": 1796682869034,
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

> Exported from The One File on 2026-12-07T22:34:29.046Z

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
- **Tags:** `["core","hub",{"type":"icon","library":"mdi","name":"zigbee"},{"type":"icon","library":"mdi","name":"wifi"}]`
- **Layer:** layer4
- **Locked:** false
- **Group ID:** null
- **Ping:** `{"enabled":false,"protocol":"http","customUrl":"","timeout":3000,"status":"unknown","lastCheck":null}`
- **Position:** 827, 748
- **Size:** 76
- **Notes:**
  - <h3>Home Hub</h3><p>Runs Home Assistant with a built in Zigbee and Thread radio.</p><ul><li>94 devices</li><li>31 automations</li><li>Nightly backup to the cloud</li></ul><pre><code>automation: leak_shutoff<br>trigger: sink or washer leak<br>action: close the main valve, flash the hall red</code></pre>
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"selfhst","name":"home-assistant"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"ceiling-light"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"ceiling-light"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"ceiling-light"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"television"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"soundbar"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"motion-sensor"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"coffee-maker"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"lightbulb-group"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"smoke-detector"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"water-alert"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"speaker"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"fridge"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"doorbell-video"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"lock-smart"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"motion-sensor"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"garage"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"ev-station"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"cctv"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"valve"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"washing-machine"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"water-alert"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"robot-vacuum"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"home-import-outline"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"desk-lamp"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"blinds"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"air-filter"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"water-percent"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"fan"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"cctv"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"string-lights"}}}`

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
- **Styles:** `{"all":{"titleSize":30,"subSize":22,"icon":{"library":"mdi","name":"sprinkler-variant"}}}`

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

