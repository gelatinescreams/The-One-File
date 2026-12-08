#### CHANGE LOG

### Version 4.2.2 /\ 12-7-26 Polishing, themed mode seperation, performance fix and security
* **Better Seperation of Map Types**
  * Ideas in Mind Map, Players in Sports, Devices in Smart Home, Elements in Floor Plan. Every button, panel, export and tooltip (or atleast 98% of them and working towards 100%)
  * Add Node opens on the mode's own shapes, and dragging + Node or + Rack onto the canvas drops the mode's shape instead of a server
  * A new tab keeps the file's mode. Skip on its welcome screen no longer sends it back to Network
  * Markdown export uses the mode's words and skips empty network fields, and import reads every mode
  * Port Map only lists real connections
  * Offset labels and sports shapes are named the same in Core and Networkening

* **Faster**
  * Dragging on big maps is about 6x faster
  * Big maps redraw 2 to 3 times faster. A 600 node map with 1,800 labels went from 650 ms to 180 ms per redraw
  * Saves are smaller, the nodes are no longer written into the file three times

* **New Stuff**
  * Each tab keeps its own undo history
  * Rack IP / Network Range shows on the map
  * Zones are numbered per tab, walls finish with Enter or a double click
  * M key shows or hides the minimap
  * PNG and SVG exports are named after the map and tab with your local date
  * Animation toggles, selection box style and your theme preset now save with the file
  * Importing an encrypted HTML file asks for its password
  * Skip to canvas link and names on every button for screen readers
  * Core node labels default to 18 and 13 px like Networkening

* **Security**
  * Both files carry a strict Content Security Policy. No inline scripts or click handlers, only the file's own code runs, checked by hash
  * Fixed an issue where opening an encrypted file and saving it saved it unencrypted (Networkening)
  * Fixed an issue where an icon inside a shared file could send the app to another website. Icons can only contain SVG now (Networkening)
  * Snapshots and drafts now belong to each file. Another map opened in the same browser can't see or restore them
  * Encryption passwords need at least 8 characters
  * Encrypted saves no longer show layer names
  * Saving never writes an open note's decrypted text into the file, and a new note starts empty
  * Shared files can no longer set the status check interval to 0 and flood a device. Before you agree, the prompt shows the interval and every host on every tab, with the full address of custom checks (Networkening)
  * Status checks stop on timeout and keep it between 0.5 and 30 seconds (Networkening)
  * CSV and audit log exports are guarded against spreadsheet formulas
  * Imports are checked before they are used: node fields, rack units, U heights, ids like __proto__, and audit logs (merged instead of replacing yours)
  * Encrypted files need at least 1000 key iterations (Core)
  * Custom languages stay in your browser, a file can't carry one in
  * Password prompts hide what you type
  * The audit log stays out of browser storage, and only a file's own entries load with it
  * Opening a draft always asks first, even on a blank file
  * Icon libraries are pinned to exact versions, and inlined icons can't carry page wide styles (Networkening)
  * The help no longer loads an icon from the internet when the file opens (Networkening)

* **Networkening Edition**
  * Status checks, sounds and notifications only show and run in Network Topology mode
  * Online and Offline are now Reachable and Unreachable, which is what a browser can actually tell
  * Status pill no longer covers the minimap or its Map button
  * Status counts only include devices that were actually checked
  * A status check URL ending in / no longer checks //favicon.ico
  * A missing icon tag shows Icon not found and a ? badge instead of a blank one
  * CSV export writes icon tags as icon:library:name instead of [object Object], and CSV import reads them back
  * Autosave keeps the current tab's images, and rollback restore brings them back
  * Cloning a node can't overwrite another one with a similar name
  * View only inspect shows notes and icon tags properly, and turning view only off brings the phone toolbars back
  * Leaving rack view returns to your last zoom and position
  * Opening a line, zone or label closes the image panel
  * Drawing a wall freehand shows the wall pattern while you draw
  * Arrow keys move zones and text labels too
  * Layer filter makes hidden items unclickable
  * Undo marks the file as changed
  * New note titles follow your language
  * Importing a JSON, CSV, Markdown or HTML file keeps the icons of every tab, so other tabs no longer download theirs again

* **Bug Fixes**
  * Fixed undo after switching tabs copying one tab over another
  * Fixed undo after a full import mixing two maps together
  * Fixed saving with a note or dialog open, which saved it open and left notes stuck read only
  * Undo after dragging a group puts zones, labels and lines back too (Core)
  * Pasted and cloned items get their own tags, notes and points instead of sharing them with the original. Clones keep Hosted On (Core)
  * Playing a recording can be undone and marks the file as changed
  * Rollback versions are real copies and restore correctly
  * One undo per drag or slider move, and a plain click no longer adds one
  * Undo covers adding, deleting and renaming images
  * A bad import is checked first and no longer leaves a half replaced map
  * CSV import handles notes with line breaks, quotes and pipes, so the file's own exports import cleanly. Add mode checks fields like a full import
  * Empty Role can be clicked and filled in again
  * Canvas gradient works after Start Mapping
  * Rack Canvas settings only show in network mode
  * Printing with pop ups blocked tells you instead of failing
  * Dragging several nodes against the canvas edge keeps them together
  * Animation toggles work before Settings has been opened
  * Icon tags survive save and reopen
  * Markdown export keeps colours exactly
  * Light theme PNG export, PNG bounds and minimap sizing fixed
  * Legends no longer show a row for walls
  * Tabs dialog counts update right away on a new tab
  * Tools reset when you change tabs, Escape exits the active tool
  * A cleared text label gets its default text back, pasted texts get their own ids
  * Toolbars wrap instead of overlapping on small screens
  * On phones the minimap starts closed and stays small when opened
  * Export filenames no longer repeat the tab name
  * Same button names in both editions
  * Cmd shortcuts work on a Mac, and Ctrl+Shift+Z redoes
  * View only mode can't be edited from the keyboard
  * Zone, line and label drags redraw once a frame and no longer pile up listeners
  * The welcome screen no longer stacks click handlers every time it opens
  * Search only dims lines when neither end matches
  * A cancelled touch ends a drag instead of leaving it stuck
  * Notes search works with plain global notes (Core)
  * Saved themes no longer carry canvas size, layer names or the mapping mode
  * Names with a $ sign show correctly in messages
  * Odd ids no longer break rename, resize or rotate
  * Placeholder text in fields is easier to read
  * Port Map CSV, note types, Click to add, tooltips and snapshot names follow your language, and a few labels lost their hyphens
  * Language data cleaned up, a few labels were listed twice and some note titles never showed
  * Floor Plan has a Sensors & Coverage category, so access points, motion sensors, smoke detectors and sprinklers can show their coverage, not just cameras

### Version 4.2.1 /\ 11-12-26 Custom racks sizes, a few additions and bug fixes
* **Custom Rack Sizes** ([#53](https://github.com/gelatinescreams/The-One-File/issues/53)) Thanks @Otterface 
  * Racks can now be any size from 1U to 100U. Pick "Custom size" when adding a rack or in the rack's side panel
  * Great for 20U racks, 8U 10 inch mini racks, 3D printed and LACK racks
  * Connections to devices inside a rack are fixed. On the map they come out of the rack, and rack view shows a labelled stub for every connection leaving the rack
  * Open Rack View button in the rack's side panel, and Enter on a selected rack opens it
  * U numbering top down or bottom up, per rack
  * Front and rear devices with a side by side front and rear view, plus full depth devices that use both sides
  * 0U side rail devices like PDUs that don't use up any rack units
  * Export a rack elevation as CSV or print it
  * Rack Unit and U Height now check what you type, no more devices stacked on each other or hanging off the end
  * Adding a device to a rack drops it in the lowest free slot and keeps its connections

* **Security**
  * Fixed a port map and recordings bug
  * Fixed a language issue where imported files could sneak in a custom language that runs scripts
  * Encrypted saves no longer leave the Port Map readable (Core)
  * Images and backgrounds from other websites in a shared file no longer load on their own. Click Load remote image if you trust it
  * Recordings and tab names from imported files are checked before they are used

* **Networkening Edition**
  * Status summary showing how many are up and down, a down count in the browser tab, plus optional sound and notifications
  * Moved Web Icon Tag to a small "+ Add Icon Tag" button right next to "+ Add Tag"
  * Status checks no longer pile up, pause when the tab is hidden, take a port per node, handle IPv6, and say "blocked by the browser" instead of offline when an https page can't reach an http device
  * Added missing translation labels

* **Bug Fixes**
  * Fixed invisible ghost devices on rack delete.
  * IP, Role and MAC can be cleared again
  * View only mode no longer errors when you click a connection, and hides + Rack
  * Ctrl+F, Ctrl+L and Ctrl+G no longer get eaten by shortcuts
  * Rack view back button shows the right name in every mode
  * Tabs window shows each tab's counts in that tab's own words
  * Full CSV restore brings images back
  * The header wraps on smaller screens instead of covering the draw toolbar
  * Recordings list and bulk toolbar fit on smaller screens
  * Much smoother dragging on big maps
  * Files now open at their saved zoom and pan, and every tab remembers its own view
  * Zone legend names are kept when you save, open or import
  * Markdown export and import now keep everything: drawn lines, rack face and depth, coverage zones, images and legends
  * Sports X and O markers take your colours
  * Hosted On, duplicate IP marks and other network only settings stay hidden outside network mode
  * Encryption explains itself when the file is opened from a plain http address instead of throwing an error
  * Enhanced connection labels
  * Snap to grid (hold Alt to drag freely)
  * Custom canvas size for big maps
  * Fixed a bug where adding a tag or an icon tag could not be undone  
  * Tidy layout button lines everything up by its connections, one undo puts it all back
  * Duplicate and reorder tabs
  * Rename layers
  * Copy and paste a whole selection with its connections, even into another tab. Clone keeps connections too
  * Bulk Lock, Group and Edit (layer, tag, colour, rack) from the selection toolbar
  * Duplicate IP warnings
  * PNG export at 2x and 3x, the whole map, and transparent backgrounds
  * CSV export and import keep ids and connections, so a hand edited spreadsheet comes back together. nmap XML import too
  * Hosted On is now in Core as well, with a dashed line from a VM to its host
  * Reduce Motion setting that follows your system by default
  * Brand new demos: rebuilt Homelab and Corporate, plus Smart Home, Floor Plan, Mind Map and a Sports playbook with plays that replay. See [Demos](README.md#demos)
  * Press ? for a keyboard shortcut sheet. Ctrl+S saves, Ctrl+F searches, Backspace deletes. See [Keyboard Shortcuts](keyboard-shortcuts.md)
  * Core and Networkening brought in line on errant code
  
### Version 4.2.0 /\ 11-3-26 Accessibility, completion and squashing a pile of bugs
* **Security**
  * Notes are now cleaned before they show. Shared or imported files can no bad scripts
  * Fixed an issue where global note names could run code from the View, Edit and Delete buttons
  * Fixed an issue where a node name containing a closing script tag could break out of the saved file
  * Fixed an issue where encrypted saves still kept the selected node details (name, IP, MAC, role) in plain text. Encrypted saves now get a generic title and filename too
  * Fixed an issue where rollback history and autosave kept a plain text copy in your browser while encryption was on
  * Fixed encrypted global notes never opening (always said wrong password)
  * Stronger encryption: new files use 600,000 key iterations. The file now remembers its own settings so all of your older encrypted files still open
  * Imported files can no longer tamper with built in objects

* **Accessibility** The One File now works with a keyboard and screen readers (beta)
  * Every button, toggle, dialog and form field has a been proper name
  * Tab into the canvas and move between nodes, racks, connections, text labels, zones and images
  * Enter opens details, Escape takes you back, Alt + Arrow moves an item one grid step (undo works), Delete removes
  * Hidden list that mirrors your whole map for screen readers, plus spoken updates when things are added, moved, deleted or saved
  * Better contrast on buttons, accent text and help text across all 13 themes.
  * See [Keyboard Shortcuts](keyboard-shortcuts.md) for the full list

* **Mapping tab types and their functions**
  * Mind map, sports, smart home and floor plan modes no longer show network words like IP, ports, port map, racks or 42U
  * Network only fields are hidden outside network mode. Layers, categories and placeholders now match the mode you are in
  * Rack delete button now uses the right name (Delete Folder, not Delete Player)

* **Bug Fixes**
* **Core Edition & Networkening**
  * Node Role can now be edited
  * Fixed the grid toggle turning itself back on when changing canvas colors
  * Added a heads up when you try to close with unsaved changes
  * Rollback history now keeps the latest 10 (previous 50 failed in real world space of a single html file) and cleans up after itself when browser storage gets full
  * Welcome screen "Top Bar Background" is now correctly labeled Page Background, and the welcome theme now matches settings
  * Added missing language keys
* **Core Edition**
  * Images now stay on their own tab
  * Edge animation style and text opacity controls now actually do something
  * Rack contents count shows again
* **Networkening Edition**
  * Icons are now checked and cleaned before they hit the canvas
  * Opening a file with auto ping on now asks before it starts pinging. Custom ping URLs are limited to http and https
  * Fixed HTML import dropping images
  * Added rack slot collision checks and drag to create from Core
  * Fixed the mobile Import and Export help buttons being swapped

* **TheOneFile_Verse**
  * Rooms skip the unsaved changes warning (rooms save on their own) and never ask joiners about live status checks
  * Remote edits no longer steal keyboard focus
  * Synced icons are cleaned again after every sync

### Version 4.1.5 /\ 3-26-26 Enhanced 'Create', UI polish and squashing a sneaky bug and TheOneFile_Verse 1.8.6
* **Enhanced Create**
  * Added more options to the Create New Node & Rack modals.
  * Added icon preview box to the Create New Node & Rack modals.

* **Bug Fixes**
* **Core Edition & Networkening**
  * Fixed Assigned Rack dropdown snapping back to "None" after changing in the edit Node and Rack sidebar/footer

* **TheOneFile_Verse 1.8.6** Further improvements to Network Auto Discovery scanner/editor
  * See [TheOneFile_Verse changelog](theonefile_verse/changelog.md) for full details

### Version 4.1.4 /\ 3-4-26 Testers finding the stragglers. Thank you to everyone!
* Added custom port label logic to the canvas that allows port labels to find the next blank space automatically. (this is v1 and will likely be upgraded). Thanks to [jbr1989](https://github.com/jbr1989) [#44](https://github.com/gelatinescreams/The-One-File/issues/44)
* Fixed an issue where port maps were not showing on the canvas. Thanks to [jbr1989](https://github.com/jbr1989) [#44](https://github.com/gelatinescreams/The-One-File/issues/44)
* Fixed an issue where port maps were not displaying correctly in b&w print preview. Thanks to [jbr1989](https://github.com/jbr1989) [#44](https://github.com/gelatinescreams/The-One-File/issues/44)
* Added version number to the bottom of settings modal for better versioning and TheOneFile_Verse tracking Thanks to [jbr1989](https://github.com/jbr1989) [#43](https://github.com/gelatinescreams/The-One-File/issues/43)

* **Core Edition**
  * Fixed an issue where connections dropdown were not displaying correctly in node and rack information panel(s)

* **TheOneFile_Verse 1.8.0** Added a few settings, fixed some bugs, annoyances, security and production friendly hierarchical structure
  * See [TheOneFile_Verse changelog](theonefile_verse/changelog.md) for full details
  
### Version 4.1.3 /\ 2-14-26 Styles, bugs and TheOneFile_Verse 1.5.2
* Fixed an issue where scrolling down on modals was not possible on some mobile environments
* Fixed an issue where draw and add connection buttons would show at inverse times
* Fixed an issue where the draw button would dissapear on mobile in some rare cases during import
* Fixed an issue where JSON import was not working in networkening edition
* Fixed one (1) missing and incorrect language keys from networkening edition
* **New Demo**
* **TheOneFile_Verse 1.5.2** Auth flow fixes, error logging, version tracking
  * See [TheOneFile_Verse changelog](theonefile_verse/changelog.md) for full details

### Version 4.1.2 /\ 1-12-26 Image support, Notes Enhancements and Squashing Bugs
* **Image System**
  * New image upload icon added to toolbar
  * Drag and drop images added to canvas
  * Each image has their own customizable styles
  * Images are compressed for the one file purpose. NOT FOR ARCHIVING!

* **Notes System Enhancements**
  * Added rich text editor to all notes
  * Added notes linking to main notes hub with notes search
  * Added search to all individual notes sections
  
* **Bug Fixes**
  * Fixed outlined zones rendering on top of nodes
  * Fixed z order issue where outlined zones appeared above nodes and racks
  * Fixed wall style overwriting opacity with hardcoded value
  * Fixed recordings not saving with HTML export in some rare cases
  * Fixed and issue where zones and text labels not captured in recordings
  
* **Core Edition**
  * Fixed errant translation keys for the language system
 
* **Networkening Edition**
  * Fixed Zone line style dropdown not working.  Big thank you to legendary tester [mohacc2008-ctrl](https://github.com/mohacc2008-ctrl)
  * Fixed z order issue where outlined zones appeared above nodes and racks
  * Fixed four (4) missing and incorrect language keys

### Version 4.1.1 /\ 1/12/26 Step by step recording
* **Added step by step recording**
  * Step by step recording mode (green ●+ button) for manual frame capture
  * Each step plays for 1 second in playback
  * Keyboard shortcuts for recording: R (real time), Shift+R (step), Space (add step/play/pause), P (play)

### Version 4.1.0 /\ 1/12/26 The Vision Converges
* **Added custom language system**
  * full GUI for language editing
  * or import/export via json
  * language system available in the main settings menu
  * more translations are coming in the future
* **Expanded Mapping Modes**
  * added Sports, MindMap, Smart Home and Blueprint
  * each with their own custom sports grid
* **Expanded Grid System**
  * new network grids available : dots, blueprint
  * new sports grids available : basketball, american football, football(soccer), hockey, baseball, tennis
* **Full motion recording system**
  * record and play back different situations on your map type
  * saves replays to your data and/or export them as movies (webm)
* **Orthogonal Overhaul** Complete rewrite of the entire connections system. 
  * Create waypoints anywhere on the connection and drag it around.
  * custom script that re evaluates routing in real time, no matter how many way points you need.
  * double click on desktop and long press on mobile
* **Added a new welcome modal to make map mode switching easier**  
  * each tab has its own mapping type. unlimited options
* **Tons of performance tweaks**
  * updated preset themes	
* **Added new demo browser**  
* **Tons Of visual fixes**
* **Added new print color option**
* **TheOneFile_Verse enhancements + fixes** [More information on TheOneFile_Verse](https://github.com/gelatinescreams/The-One-File/tree/main/theonefile_verse)

### Version 4.0.0 /\ 1/6/26 Stable + TheOneFile_Verse
* **4.0.0 Stable! Thank you to everyone!**
* **TheOneFile_Verse launch** An easily deployable, Docker based, real time collaboration wrapper that enables multiple users to work together!
  * [TheOneFile_Verse online demo](https://multiverse.therecanonlybe.one/s/0388e827-e374-435a-bea1-8702db394e73)
  * *join from different browsers to see real time changes*
* [More information on TheOneFile_Verse](https://github.com/gelatinescreams/The-One-File/tree/main/theonefile_verse)
* **Fixed an issue where nodes and racks did not display correctly in print export**
* **I am working on new demos with all the included features**

### Version 3.9.9.9 /\ 12/29/25 Upgraded Animations, minimap and editable options
* **Coverage zones now work on 11 device types**
  * Camera, CCTV, Doorbell
  * Motion Sensor, Smoke Detector
  * Access Point, WiFi, Router
  * Sensor, IoT, Sprinkler

* **Added new editable Detection Zone properties**
  * Inner Radius : Add inner dead spots to zones
  * Opacity : Control zone fill transparency
  * Gradient Fade : Zone fades from center to edge
  * Border Color : Separate color for zone outline
  * Border Width : Thickness of zone outline
  * Border Style : Solid, dashed, or dotted outlines
  * Border Opacity : Transparency of zone outline

* **Added text labels to coverage zones**
* **Added editable text labels properties to coverage zones**

* **Added animation types**
  * Sweep : Pan back and forth
  * Pulse : Breathing/scale effect
  * Rings : Expanding circles emanating outward
  * Spin : Continuous rotation

* **Added Zone Presets**
  * Security Cam, PTZ Cam, Motion Detect
  * WiFi Strong, WiFi Extended
  * Smoke Alarm, Sprinkler Arc
* **Save your own custom presets!**

* **Added new Bulk Operations for zones**
  * Bulk Copy : Copy zone style from first selected node
  * Bulk Paste : Apply copied style to all selected nodes
  * Bulk Toggle : Enable/disable zones on all selected nodes
  
* **Updated Line legend to includes zones**
  * Auto generated legend showing zone colors
  * Editable labels for each zone color
  * Click color swatch to select nodes with that zone color for faster editing

* **New Main Settings : Animations & Zones**
  * Master toggles (all animations, all zones)
  * Type toggles (sweep, pulse, rings, spin, connections)
  * Category toggles (cameras, doorbells, motion sensors, smoke detectors, wifi/AP/router, sensors/IoT, sprinklers)

* **Minimap Improvements**
  * Removed all animations and coverage zones from minimap (performance improvemnet and useless visually)
  * Simplified node shapes in minimap
  * Circles for regular nodes
  * Squares for racks
  * Outlined diamonds for animatable devices
  * Added wall rectangles from free draw to minimap
  * Added orthogonal routing display to minimap
  * Fixed: resizing nodes now updates minimap immediately

* **Welcome Message addition**
  * Click or tap anywhere to dismiss early.

* **Improved: HTTP Ping / Status Monitoring for Networkening edition**
  * More reliable detection that now uses image load method to verify server actually responds with valid content. Built in fetch fallback for edge cases.
  * Added response time tracking (e.g., "47ms")
  * Batched checking now checks nodes in groups of 5 for faster bulk checks without overwhelming the network
  * Added advanced timeout handling
  
* **General Bug Fixes**  

### Version 3.9.9.8 /\ 12/22/25 Animations, walls, settings, themes and tidying up for 4.0
* **Theme System Overhaul**
  * Added 8 preset themes organized by category
  * Save your own custom themes for easy tab theming
* **Animated Connections with Flow**
  * Show which way data is flowing for all, some, or any amount of custom connections
  * Includes options for all the flow settings
* **CCTV/Camera nodes now have FOV Cone options for both stationary and PTZ cameras**
  * Cone can be animated and animation carry over to minimap
* **Added 13 new device icons in a new "Smart Home" dropdown category:**
  * Thermostat, Video Doorbell, Smart Lock, Smart Bulb, Smart Plug, Smart Speaker, Smart TV, Smart Hub, Smoke Detector, Motion Sensor, Garage Door, Sprinkler, Robot Vacuum
* **Bug fixes for Core + Networkening Editions**
  * Removed unused code
  * Fixed rotate actions and added -360 degrees on canvas assets
  * Added defensive checks to prevent potential very edge case crashes
  * Replaced port map links with buttons for better UI on both desktop and mobile
  * Camera FOV cones render on the minimap with synchronized animation
  * Line (✏️), Rectangle (▭), and Text (T) tool buttons now pulse with glow animation when active to add visual feedback so users know to click "Done" to exit drawing mode
  * Resize Handles now scale with border width(s)
  * Fixed a memory leak where pressing Escape to close the Rack Unit or U Height editor could cause erratic behavior after repeated use
  * Port Map Export: Fixed CSV export producing malformed files when device names contained quotes or special characters
  * Undo now works after importing JSON files
  * Markdown import now validates connections and invalid links are skipped instead of creating broken edges
  * Welcome message no longer disappears after saving and refreshing
* **Bug fixes for Networkening Edition**
  * Removed localStorage icon caching
  * Old exported cached icons are automatically cleaned up on first load

### Version 3.9.9.7 /\ 12/19/25 Import/export, saving and updates for editors
* **Improved the import/export system**  [read more: import-export-save.md](import-export-save.md)
* **Added markdown export and import**  Ala, Git versioning!
  * Edit and create in your favorite markdown editor
  * This also allows git versioning!
* **Added csv export and import**  
  * Edit and create in your favorite csv editor
* **Added print option**  
  * Removes the background and makes the entire canvas print friendly
* **New import/Export mobile menu**  
* **Bug Fixes**  
  * Fixed minimap rendering nodes twice (performance)
  * Fixed event listener memory leak in edge drag handlers
  * Fixed Mac keyboard shortcuts (SORRY APPLE)

### Version 3.9.9.6 /\ 12/17/25 Stretching version numbers AND lines too!
* **Big performance update**
* **Orthogonal routing update** [changelog.md](changelog.md)
  * New orthogonal routing option draws clean 90 degree angle connections
  * Three routing styles available: Orthogonal, Curved, and Straight
  * Change between all of them in the settings at any time OR mix and match them   
* **Auto Recovery**
  * If your browser crashes or you accidentally close the tab, your work is saved in your local browser
  * If you want to clear this cache, use the Clear All option in settings
* **Enhanced Search** : Search now zooms in and out of the canvas automatically to group found items
* **Mobile Undo** : Add three finder tap anywhere on the canvas for undo on mobile devices
* **Performance Under The Hood**
  * Multiple rapid changes are now batched into single redraws
  * Minimap updates are throttled during pan and zoom
  * Drop shadows and pulse animations automatically disabled when zoomed out below 50 percent
  * Mouse and touch pan handlers optimized to prevent layout thrashing
  * CSS containment added to panels and viewport for faster rendering
  * Undo performance updates
  * Minimap performance updates
  * Custom Orthogonal gap function : edges show gaps where they cross other orthogonal edges
  * Refactored update/import function
  * Refactored background grid for performance
  
### Version 3.9.9.5 /\ 12/14/25 The ports enhancements update
* **Port connections section in node/rack panel** : See all ports connected to a device at a glance
* **Click to edit unassigned ports** : Assign ports directly from the devices
* **Port JumpTO** : Click ↗ to jump to that connection on canvas and highlight it
* **Edge color indicators** : Added color codes to the dedicated port view for easy reference
* **Duplicate port warning** : Added a vert simply alert when assigning a port already in use on that device
* **Squashed port bugs** : Squashed some small related ports bugs

### Version 3.9.9.4 /\ 12/14/25 Further fixes towards 4.0 Stable
* Fixed an issue where entering rack view would freeze the canvas on mobile
* Fixed an issue where node creation could be interrupted in rare cases
* Fixed pedantic HTML sanitations for inputs
* Added a function to sanitize inputs

### Version 3.9.9.3 /\ 12/13/25 Added Advanced Ports View
* Fixed [#27](https://github.com/gelatinescreams/The-One-File/issues/27)** thanks to [@lehnerpat](https://github.com/lehnerpat) for debugging
* Fixed an issue where modals were not closing correctly in the background

### Version 3.9.9.2 /\ 12/11/25 Added Advanced Ports View
* **Added New Ports View [#25](https://github.com/gelatinescreams/The-One-File/issues/25)** thanks to [@mohacc2008-ctrl](https://github.com/mohacc2008-ctrl) for the request
* **Squashed Bugs**
* * Fixed a bug where deleted tabs were not leaving the old canvas view
* * Fixed a bug where foldables and some tablets showed desktop elements
* * Started to refactor a few core elements for future updates

##### Version 3.9.9.1 /\ 12/10/25 Getting close to 4.0 Stable!
* **Fixed Search [#24](https://github.com/gelatinescreams/The-One-File/issues/24)**
* **Upgraded and fixed the undo system**
* * Edit node name/IP now undoable
* * Edit/delete/add tags now undoable
* * Edit/delete notes now undoable
* * Resize node (slider + reset) now undoable
* * Change shape now undoable
* * Style changes (colors, fonts, borders) now undoable
* * Edit width/color/direction/style now undoable
* * Delete edge now undoable
* * Edit/delete edge notes now undoable
* * Drag custom edge points now undoable
* * Edit color/border color/border width/style now undoable
* * Delete zone now undoable
* * Delete zone notes now undoable
* * All 9 text properties (font size, color, weight, style, align, decoration, bg color, bg enabled, opacity) now undoable

* **Squashed Bugs**
* * On mobile/tablet, users could still drag canvas elements (nodes, rectangles) even when View Only mode is enabled.
* * Ctrl+A (Select All) now shows correct total count (was only counting nodes)
* * (Shift multi select) Marquee select no longer accumulates between selections
* * Misc code refinement

##### Version 3.9.9 /\ 12/10/25 Hotfix release for desktop multi select
* **Added back mobile core functions from updating the audit system

##### Version 3.9.8.1 /\ 12/10/25 Hotfix release for desktop multi select
* **fixed a bug where mutli select with shift on desktop counted all entities it crossed

##### Version 3.9.8 /\ 12/10/25 View only mode + multi select for desktop

* **Added View Only Mode in Settings** Disables all editing while keeping pan and zoom
* * Click or tap any canvas item five times to inspect its details while in View Only Mode
* **Upgraded and fixed the Audit log.** Moved it to the stored JSON. Audit log now transfers with the save!
* * Added smart migration to merge old localStorage audit with new JSON storage
* **Added new core shapes to both versions.**
* **New desktop mutli entity select option added.** [#21](https://github.com/gelatinescreams/The-One-File/issues/21)  + more : Special thanks to [@mitchplze](https://github.com/mitchplze)
* * Hold shift and click+drag on empty canvas to select multiple items at once
* * Selection box colors can be customized in Settings

##### Version 3.9.7 /\ 12/9/25 Squashing Bugs

* **Special thanks to @mitchplze for testing and reporting on some of these fixes**
* **Bug Fixes**
* * Fixed duplicate buttons appearing in saved files after multiple saves
* * Fixed toolbars staying in desktop layout when resizing window to mobile size
* * Fixed duplicate import button in Settings
* * Removed unused code to reduce file size
* * Zone line style (solid, dashed, dotted) can now be changed after creation. 
* **Squashing more bugs** [#21](https://github.com/gelatinescreams/The-One-File/issues/21)  + more : Special thanks to [@mitchplze](https://github.com/mitchplze)
* **Networkening Edition Fixes:**
* * Dropdown now shows "Custom Icon" when a web icon is selected. [#19](https://github.com/gelatinescreams/The-One-File/issues/19)
* * Switching to any core shape automatically clears the web icon [#19](https://github.com/gelatinescreams/The-One-File/issues/19)
* * Web icons keep their original colors until you change them [#19](https://github.com/gelatinescreams/The-One-File/issues/19)
* * Fixed web icon colors persisting when selecting a new icon. New icons now display their natural colors instead of inheriting previous custom colors. [#19](https://github.com/gelatinescreams/The-One-File/issues/19)
* * Fixed selfh.st icon search to only show icons that have SVG versions available. (for editability) [#19](https://github.com/gelatinescreams/The-One-File/issues/19)

##### Version 3.9.6 /\ 12/8/25 Rack canvas fixes

* **Can now view and edit nodes that are inside a given rack just by selecting a rack and using the sidebar / mobile footer**
* **Updated all keyboard shortcuts to work with new canvas draw tools**
  * Fixed a bug where cloning racks with nodes inside would not clone the nodes
  * Fixed a bug where deleting nodes and racks via the information panel was broken
  * Fixed a bug where nodes were created at the bottom of canvas in rack view regardless of user view
* **They will now generate in the center of users view**
  * Fixed a bug where page titles were overriden by tab titles
  * Fixed a bug where canvas information panel from previous tabs would stay selected after tab switch 

##### Version 3.9.5 /\ 12/7/25 The Styles Update!

* **Added all available styling options to settings**
* **Canvas Styling** Added seperated styling for the main canvas and rack view canvases
  * Added additional syling options to free draw tools

##### Version 3.9.4 /\ 12/6/25 Canvas bug fixes

* **Help Tab** Added keyboard and mouse how:to in ?help
* **Various bug fixes including**
  * Added additional styling options for free draw tools
  * Fixed a bug where cloned nodes inside racks would clone to main canvas
  * Fixed a bug where free drawn rectangle zones would not allow outlined style
  * Fixed a bug where free drawn lines were not draggable after creation
  * Fixed a bug where free drawn lines were not editable after creation
  * Fixed a bug where free drawn rectangle zones were not editable after creation
  * Fixed a bug where free drawn rectangles zones had no custom styling inputs
  * Fixed a bug where free drawn tools were not grouped correctly with nodes and racks
  
##### Version 3.9.3 /\ 12/5/25 Mobile bug fixes

* **NEW 3.9.3** Mobile fixes. 
* **Various bug fixes including**
  * Rewrote every mobile touch event
  * Cleaned mobile core
  
##### Version 3.9.2 /\ 12/5/25 Bug fixes

* **NEW 3.9.2** Styles per tab! You can now set different styles for each topology tab.
* **Various bug fixes including**
  * Fixed a bug where rack and node colors were not applying correctly
  * Added node and rack border along with fill to icons
  * Fixed a bug where rack view can get stuck
  * Fixed a bug where rack height and rack unit got swapped causing drag errors in rack view
  * Fixed a bug where lines could be added to a node when the node was inside a rack
  * Fixed a bug where lines would persist after a node is added to a rack
  * Fixed various dragging and dropping bugs
  * Changed the icons to not animate on desktop (this was implemented in version .2, well before the style sidebar)

##### Version 3.9 /\ 12/4/25

* **NEW 3.9** Tabs, snapshots, action audits and notes! (encrypted also)
  * Tabs are now implemented. This allows unlimited locations of topologies, still one file!
* **NEW 3.9** General topology notes are now implemented. You can also encrypt per note.
* **NEW 3.9** Snapshots are now implemeted. Auto save and manual save is available.
* **NEW 3.9** Action audits are now implemeted. This allows you to audit whether or not the file has been tampered in an easy to read log.
  * *Note: Both snapshots and audits are local browser only and do not trasnfer to another device. This feature is coming in 4.0*
* **NEW 3.7** The Rackening!!
  * Add any rack size from 6-48 and open it as its own canvas with U slot placement of nodes, new and existing, enabling unlimited hierarchical rack layouts.
* **NEW 3.7** Layers upon layers!!
  * Choose between physical, logical, security and application layers for anything and easily toggle visibility between them.
* **NEW 3.7** Added Racks and individual rack canvasses!
* **NEW 3.7** *Major workflow enhancement release with full keyboard control and mobile optimization*
* **NEW 3.7** The Rackening!!
  * Add any rack size from 6-48 and open it as its own canvas with U slot placement of nodes, new and existing, enabling unlimited hierarchical rack layouts.
* **NEW 3.7** Layers upon layers!!
  * Choose between physical, logical, security and application layers for anything and easily toggle visibility between them.
* **NEW 3.7** Added Racks and individual rack canvasses!
* **NEW 3.7** *Major workflow enhancement release with full keyboard control and mobile optimization*

##### Version 3.7 /\ 12/3/25
* **NEW 3.7 Advanced Keyboard Navigation**
  * **Arrow Keys** Move selected nodes 1 pixel in any direction for precise positioning
  * **Shift + Arrow Keys** Move selected nodes 10 pixels for faster adjustments
  * **Tab** Cycle forward through all nodes in current view
  * **Shift + Tab** Cycle backward through all nodes in current view
  * **F** Focus camera on selected node(s) with automatic zoom and centering
* **NEW 3.7 Node Lock System** Prevent accidental movement of positioned nodes
  * Lock individual nodes or multiple nodes at once
  * Visual lock indicator on locked nodes
  * Locked nodes cannot be moved by dragging or keyboard
  * Works with multi selection for batch operations
  * Lock status persists in saved files
* **NEW 3.7 Node Grouping System** Move related nodes together as a unit
  * Group multiple nodes to move them as a single unit
  * Visual group indicator (dashed outline) on grouped nodes
  * Drag any group member and all nodes in the group move together
  * Groups respect lock status (locked nodes stay in place)
  * Create and dissolve groups dynamically with keyboard shortcut
  * Group membership persists in saved files
* **NEW 3.7 Enhanced Mobile Experience**
  * **Double tap empty space to exit rack view** Quick navigation without button press
  * **Lock Toggle button** in mobile multi select menu for easy locking on touch devices
  * **Group Toggle button** in mobile multi select menu for easy grouping on mobile
  * Haptic feedback (vibration) for double tap actions on supported devices
  * Smart gesture detection (pan vs tap) prevents accidental actions
* **NEW 3.7 Rack View Improvements**
  * Nodes created while in rack view automatically assign to that rack
  * Drawing tools (free draw, rectangles, text) properly disabled in rack view with clear feedback
  * Improved workflow prevents accidentally placing elements in wrong view
* **A more detailed list of changes is included below**
  * [Change Log](changelog.md)

##### Version 3.5.1 /\ 12/2/25
- **NEW 3.5.1** Small style fixes and mobile refactoring

##### Version 3.5 /\ 12/2/25
- **NEW 3.5** *Another major release. Thank you to Discord testers!!*
- **NEW 3.5 Add Text Labels Anywhere** Click the "T" button to place custom text annotations anywhere on your canvas with full styling control
- **NEW 3.5 Draw Rectangles/Boxes** Create visual boundaries, zones, or highlighted areas with filled or outlined rectangles in any color
* **NEW 3.5 Bulk Operations** Select multiple nodes at once with right click (or double tap on mobile) and perform batch operations:
  * Align Left, Right, Top, or Bottom
  * Distribute Horizontally or Vertically
  * Clone all selected nodes
  * Delete in bulk
* **NEW 3.5 Keyboard Shortcuts** Power user controls:
  * `Ctrl/Cmd + Z` Undo
  * `Ctrl/Cmd + Y` or `Ctrl/Cmd + Shift + Z` Redo
  * `Ctrl/Cmd + C` Copy node
  * `Ctrl/Cmd + V` Paste node
  * `Ctrl/Cmd + Plus` Zoom in
  * `Ctrl/Cmd + Minus` Zoom out
  * `Ctrl/Cmd + 0` Reset view
  * `Space + Drag` Pan canvas
- **NEW 3.5 Mobile Gestures** Touch optimized controls:
  - **Double tap** to select multiple nodes
  - **Double tap** to clone and align nodes
  - Resizable mobile footer with drag handle
  - Touch friendly bulk operations modal
- **NEW 3.5 Per Breakpoint Styling** Customize node appearance independently for Desktop, Tablet, Mobile, and Fold layouts
- **NEW 3.5 Live node search with visual highlighting**
- **NEW 3.5 Added MAC field to node**
- **NEW 3.5 Added Rack field to node**
- **NEW 3.5 Live node search with visual highlighting**
- **NEW 3.5 Upgraded Military Grade Encryption** AES 256 GCM encryption with PBKDF2 key derivation (200,000 iterations)
  - Browser native encryption, zero server involvement
  - Password protect sensitive network documentation
  - Non recoverable (no backdoors, your data stays truly private)
  - Perfect for break glass documentation with credentials
- NEW 3.1 Live Status Monitoring *(networkening version only)*
- NEW 3.1 Real time ping/status indicators on nodes *(networkening version only)*
- NEW 3.1 Visual online/offline/checking indicators *(networkening version only)*

##### Version 3.0 /\ 12/1/25
- NEW 3.0 Total mobile rewrite for core the-one-file.html
- NEW 3.0 Total css rewrite for core the-one-file.html
- NEW 3.0 : Ping/Live status for nodes added to theonefile-networkening.html
- Click here for a full online demo of the theonefile-networkening.html
- [Click here for a full online demo of the theonefile-networkening-corporate-demo.html](https://therecanonlybe.one/demos/?version=networkening&demo=corporate)
- [Click here for a full online demo of the theonefile-networkening-homelab-demo.html](https://therecanonlybe.one/demos/?version=networkening&demo=homelab)
- NEW 2.8 : Icon SEARCH with live preview
- Seperate online features version to include icons - OPTIONAL
- Use theonefile-networkening.html for this version


##### Version 2.8 /\ 11/29/25 The One File: The Networkening update!
- Totally collapsible mobile interface
- Mobile core added for future features
- NEW 2.8 : Icon SEARCH with live preview
- Seperate online features version to include web incons (OPTIONAL)
- Use theonefile-networkening.html for this version
- Icon support added (MDI, Simple Icons, Selfh.st)

##### Version 2.5 /\ 11/25/25 The One File: The Networkening update!
- NEW 2.5 : Icon SEARCH with live preview