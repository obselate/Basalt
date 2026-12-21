# Basalt Desktop Design

**The default Basalt desktop experience is the Base OS plus `basalt.desktop`.** Basalt Desktop is an optional first-party desktop environment distributed as a signed `.bpkg` bundle. A headless or low-resource device can run the same Base OS on its own.

This document records the installation model, the current implementation and proposals for the desktop experience. As we review mockups, record accepted choices here with the reason for each choice. Keep unresolved alternatives in the final section.

**Desktop GUI v1** uses Open Edge, Inline window chrome, Flush splits, numbered window pins in `Alt + Tab`, linked displays and raise on focus. The five dialog and transient window patterns below complete the accepted visual baseline. The implementation status and open design decisions are tracked separately.

## Installation model

| Use case | Installation |
|---|---|
| Headless or minimal device | Base OS with its administrative console |
| Server or embedded device | Base OS plus the services and drivers the device needs |
| Default graphical desktop | Base OS plus `basalt.desktop` |
| Desktop running supported Linux or Windows applications | Base OS plus `basalt.desktop` and `basalt.pico` |
| Alternative desktop or kiosk | Base OS plus the chosen interface and its required graphics packages |

The [OS architecture](architecture.md) and [engineering invariants](engineering-invariants.md) define the package boundary. Under `TIER-01`, windowing, GPU drivers, graphical applications and foreign OS personalities stay outside the Base OS EFI System Partition. Desktop design introduces no new kernel calls or Base OS services.

## Current implementation

The [bundle builder](../tools/Basalt.ImageBuilder/BpkgBundleBuilder.cs) groups three Ring-3 services in `basalt.desktop` alongside four split official first-party `.bpkg` applications.

| Package / Service | Binary | Responsibility |
|---|---|---|
| `GPU.VK` (`basalt.desktop`) | `GPUDRV.EXE` | Vulkan GPU service |
| `UI.COMP` (`basalt.desktop`) | `COMP.EXE` | Compose window surfaces, draw Inline chrome, manage focus, splits, and workspaces |
| `UI.SHELL` (`basalt.desktop`) | `SHELL.EXE` | Run the Open Edge shell, Start overlay, switcher, workspaces overview, and trusted prompt |
| `basalt.terminal` | `TERMINAL.EXE` | Standalone graphical terminal application with shared inline title bar chrome |
| `basalt.files` | `FILES.EXE` | Standalone file browser scoped to `/apps/basalt.files` |
| `basalt.sysmon` | `SYSMON.EXE` | Standalone monitor displaying live services, packages, and windows |
| `basalt.settings` | `SETTINGS.EXE` | Standalone settings application for appearance, display info, notifications, and permissions |

The Open Edge shell ([DesktopSession.gs](../user/Packages/Basalt.Sip.Shell/DesktopSession.gs), [OpenEdgeView.gs](../user/Packages/Basalt.Sip.Shell/OpenEdgeView.gs), [StartView.gs](../user/Packages/Basalt.Sip.Shell/StartView.gs), [SwitcherAndWorkspacesView.gs](../user/Packages/Basalt.Sip.Shell/SwitcherAndWorkspacesView.gs), [TrustedPromptView.gs](../user/Packages/Basalt.Sip.Shell/TrustedPromptView.gs), and [ShellStateStore.gs](../user/Packages/Basalt.Sip.Shell/ShellStateStore.gs)) renders the lower-left Open Edge bar, Start (Pinned grid, folders, All apps search, Quick Settings, and Notifications), Pinned `Alt + Tab` switcher, Workspace Overview, window menu, and topmost Grant/Decline trusted permission prompt. The [compositor theme](../user/Packages/Basalt.Sip.Compositor/CompositorTheme.gs) defines Slate Dark, Midnight Indigo and Graphite Light.

The Base OS administrative console (`CONSOLE.EXE`) remains available independently of the graphical session. The optional `basalt.pico` package supplies the Drawbridge Pico-process and Library OS host for supported foreign applications.

## Design direction

**Structured but formless** means users can rely on the same interactions and permission boundaries across different layouts. A user who switches from a taskbar to a dock should still be able to find an open window, see which window has focus and return to it with the keyboard.

The same principle applies to application origin. Native Basalt applications and supported Linux and Windows applications should share the same rules for moving, resizing, switching and closing windows. Show runtime details in app information or diagnostics when they help the user understand a problem.

The default installation should work as a complete desktop on first launch. Customization should be a choice users make after they have a working session.

## Open Edge

The selected layout for Desktop GUI v1 is **Open Edge with system status inside Start**.

At rest, the Basalt symbol and application icons sit directly over the wallpaper at the lower left. The symbol opens Start and has no wordmark. Pinned applications stay in place when closed. Other applications appear while running and leave the edge when their last window closes. With no applications open, the symbol and the user's pins are all that remain.

### Start and Settings

Start brings applications, system status and quick controls together. Users can check the state of the machine and act on it in the same place. This leaves the other corners clear and removes the need for a separate system tray.

The current layout study places the clock and date at the top left and notification history at the top right. The footer contains two actions. Quick Settings opens at the lower left and Power stays at the lower right. The application list gives way to the selected view while the footer stays in place.

Start opens to **Pinned**, a single grid where each cell holds one application or one app folder. A folder shows a small preview of its contents. Selecting it opens a pop-up over the grid, keeping the other pins in place. Selecting an app launches it. Clicking outside the pop-up or pressing Escape returns to the grid.

Drag one app onto another to create a folder. Drop an app onto an existing folder to add it. Users can rename the folder in the pop-up or drag an app back out to Pinned. The current study returns the last remaining app to the folder's cell when the other apps leave. These folders organize shortcuts independently of Open Edge and leave files on disk untouched.

**All apps** opens a continuous alphabetical list with a letter index beside it. Scrolling over the list moves through individual apps. Scrolling over the index moves one letter at a time. Users can also drag along the index and release to stay at a section. Typing an initial in Pinned jumps to that section in All apps.

Search appears only in All apps. Results update as the user types, with exact names and word prefixes first. Clearing the query restores the full list and letter index. The arrow keys move between applications and Enter launches the selection. Returning to Pinned preserves the user's grid and folders.

Quick Settings groups connectivity, sound, brightness, Do Not Disturb and battery status. A single Network control reflects the active connection with a Wi-Fi, Ethernet or offline icon. Opening it shows connection details and available networks. Users can choose a network, enter a password when required, reconnect or forget a saved network. Switching the radio on or off is a separate action within that view.

The Settings application handles customization and deeper configuration. A useful test for a quick control is whether the user can finish the task directly in Start. The examples below illustrate the split. The exact controls are still under review.

| Area | In Start | In Settings |
|---|---|---|
| Display | Adjust brightness | Arrange displays and change scaling |
| Sound | Adjust volume or mute | Choose default devices and configure audio |
| Network | Choose, join or forget a Wi-Fi network | Configure network profiles and advanced connection details |
| Power | Check battery charge | Configure power and sleep preferences |
| Notifications | Review past notifications and open the relevant controls | Choose how long alerts stay visible |

### Notifications

Show one temporary notification at a time. It disappears after a few seconds, with the duration configurable in Settings. Keep the event in history after the notification disappears. The notification icon in Start expands to show past events in a single list.

Selecting a live notification or its history entry opens the controls for that event. For example, a lost connection opens the network chooser. If the machine has already reconnected, the chooser shows the current connection. The history entry still describes what happened earlier.

### Maximized windows

A maximized window uses the full display. Open Edge hides until the user calls it back. The proposed interaction brings the controls over the application without moving its content. Pointer, keyboard and touch gestures remain open for testing.

## Window chrome

Basalt Desktop (`Basalt.Desktop`) uses **hybrid decorations**. Applications choose how much of the frame they draw. The choice lets a utility use the desktop defaults, a file manager share its title bar with navigation controls and a specialized application draw its own interface.

| Decoration mode | Desktop responsibility | Application responsibility |
|---|---|---|
| Standard | Draw the frame, title, drag area and window controls | Supply the title, icon and content |
| Shared title bar | Draw the standard frame and controls and designate regions for application content | Place tabs, breadcrumbs or tools inside those regions |
| Custom | Manage the application surface, focus, placement and system window actions | Draw the chrome and identify interactive controls, drag areas and resize regions |

These are design requirements for the graphical package. The region and input contracts still need specification. In every mode, system window actions should remain available through the desktop even when the application stops responding. Application chrome cannot grant access to other surfaces or authorize a trusted system request.

### Inline by default

**Inline** is the selected design for standard and shared title bars in `Basalt.Desktop`. One slim row places the title and Basalt symbol on the left and the window controls on the right. Square corners and fine strokes keep the frame light. A thin line appears above the active title and the symbol turns copper.

Terminal can leave the middle of the row open for dragging. Files can use that space for navigation, the current path and view controls. In both cases the title area remains a predictable place to grab the window. Applications that draw custom chrome still control their own layout.

### First chrome study

The first study compared the same Files and Terminal windows across four designs. Decoration mode and visual style are separate decisions. For example, an application could use the shared title bar in either the unified or adaptive design.

| Concept | Appearance | Question to test |
|---|---|---|
| Traditional | Dedicated title bar above the application toolbar | Is a predictable drag area worth the extra row? |
| Unified | Navigation and window controls share one header | Can users tell where application commands end and window actions begin? |
| Minimal | Content defines the window with little visible framing | Can users still find the drag area and recognize focus? |
| Adaptive | The header changes with window state and available width | Do controls remain easy to find as the window changes size? |

All four designs gave the frame too much visual weight. The tall headers, thick borders and rounded corners made the windows look generic.

### Second chrome study

Keep corners square and strokes fine. Give the Basalt symbol a job. It marks the drag area and turns copper when the window takes focus. The three proposals use the same Files and Terminal windows to test how much of the frame needs to be visible.

| Concept | Appearance and behavior | Question to test |
|---|---|---|
| Open Edge | The title and controls sit on separate tabs with angled ends. Clicks in the gap reach the surface behind the window. Maximizing joins the tabs into one strip. | Can users find the drag area and tell which controls belong to each overlapping window? |
| Column | A narrow strip on the left holds the controls at the top and the title at the bottom. | Is the extra vertical space worth a rotated title and a different control position? |
| Inline | The title, application tools and window controls share one row. A fine line above the title marks focus. | Is there enough room to drag the window when application tools fill the row? |

## Window management study

**Snapping moves only the window the user places.** Leave every other window in place. Keep focus on the window the user just moved. Never open a picker or fill a vacant area automatically.

**Flush** is the default for two-window splits and four quadrants in `Basalt.Desktop`. Adjacent windows meet at a single hairline. Keep the drag target wider than the visible line. Highlight only the affected edges on hover, keyboard focus or drag. At rest, leave the intersection unmarked.

The default window switcher is **Pinned windows**. The studies below explore how placement and switching work with one or many windows per application.

### Moving and arranging windows

Drag the title or unused header space to move a window. Drag an edge or corner to resize it. A click on the Basalt symbol opens the window menu. Application controls in the header keep their own input.

| Action | Proposed result |
|---|---|
| Drag to a side | Preview that half of the desktop. Release to snap only the window being moved. Leave space for Open Edge. |
| Snap a second window opposite the first | Give the two windows a shared divider. Drag it to resize both or double-click it to return to equal halves. On narrow displays the pair stacks vertically. |
| Drag a snapped window away | Restore its floating size under the pointer. Leave the other window in place. |
| Drag to the top or double-click the header | Maximize the window and hide Open Edge. Double-click again to restore its previous placement. |
| Press Escape during a drag | Return to the placement at the start of the drag. |

### Four quadrants

Drag a window to a free corner to occupy a quadrant. Use one vertical divider for the two columns. Each column has its own horizontal divider. This lets the user make Terminal taller without changing the height of Photos and Notes in the other column.

| Drag target | Result |
|---|---|
| Vertical divider | Change the width of both columns and preserve each window's height. |
| Horizontal divider | Resize the pair above and below that segment. Align the two segments when they meet. |
| Intersection | When the segments line up, move both axes together to resize all four windows. |

Double-click a divider to center it. Double-click the intersection for four equal quadrants. If a window leaves, keep its space vacant and preserve the other three rectangles. A user can place another window there later.

### Focus and switching

Selecting a window in the switcher brings it forward within its layer and moves the copper focus mark to its title. If an application has one window, selecting its active icon in Open Edge minimizes the window. Selecting a minimized window restores it in place. Closing a window removes it from the switcher and frees its pin number. A pinned application icon remains after its last window closes.

### Focus and stacking

**Raise on focus** is the default. Clicking a window's content or title bar, selecting it in Open Edge or switching to it with `Alt + Tab` gives it keyboard focus and brings it to the front of its layer. The copper title mark follows keyboard focus even when an Always on top window sits above it.

Hovering, scrolling or zooming under the pointer leaves keyboard focus and stacking unchanged. Closing or minimizing the focused window returns focus to the last focused window still visible in the workspace. Closing a background window leaves focus alone.

**Always on top** is a separate window menu action. It keeps a reference window above ordinary windows in its workspace while the user types elsewhere. A double chevron in the title bar shows that state and turns it off when selected. Minimize preserves it and close clears it. Numbered pins in `Alt + Tab` have no effect on stacking. The desktop reserves trusted prompts and shell controls above application windows.

**Focus stealing is prohibited by default.** A background application can request attention. The desktop keeps focus, stacking and the current workspace unchanged until the user chooses to switch.

For example, if an export in Photos finishes while the user types in Notes, the desktop can show a temporary notification and mark Photos in Open Edge. The next keystroke still goes to Notes at the current insertion point. Selecting the notification focuses the associated Photos window and brings it forward. The event remains in notification history.

### Pinned windows by default

Numbered window pins appear only in the `Alt + Tab` switcher. It shows pinned windows first and recent unpinned windows below. With no pins, it opens directly to Recent. Users can switch windows immediately without setting up shortcuts.

Pin an open window to give it a stable number from 1 to 9. Press its number while the switcher is open to focus it. For example, two Terminal windows titled **Release build** can keep separate numbers for arm64 and x64.

**A pin lasts for the lifetime of its window unless the user unpins it.** Changing focus, minimizing, switching workspaces, locking the session and sleeping preserve the assignment. Closing the window or losing it in a crash frees only its number. Reopening the same application or document creates a new window with no automatic claim to the old number.

Restarting clears numbered window pins. Application pins in Start and Open Edge keep their existing launch behavior.

- **Previous window** returns directly to the last focused window. Repeating the action switches between the same two windows, including two windows of one application.
- **Recent** lists the most recently focused windows that are still open and unpinned. The switcher initially highlights the previous window in whichever section contains it. Browsing leaves focus history unchanged until the user selects a window. Escape cancels.
- **By application** lists all windows for one application, including windows pinned in the switcher.
- **All windows** includes minimized windows. Show a title and a second identifier such as the project, folder or session. Typing in Recent filters all windows. Typing inside an application group narrows that group. Use only context made available to the desktop for display.

The second study uses `F6` for the previous window and `Ctrl + Shift + Arrow` for direct focus between visible quadrants. The 100-window example uses simulated windows to test navigation and selection.

While maximized, the study lets users pause at the lower left or swipe up from the bottom to reveal Open Edge over the application. It uses `Ctrl + Space`, `Ctrl + Arrow` and `Ctrl + Backquote` for testing. See [Keyboard and mouse defaults](#keyboard-and-mouse-defaults) for the accepted desktop bindings.

### Switcher comparison

The comparison used the same 100 simulated windows in each design. Navigation kept the order fixed until the user selected a window.

| Proposal | Interaction | Question to test |
|---|---|---|
| Recent strip | Preview the last six other windows with an application icon, title and context. Open All windows for the rest. | Can users recognize a recent window from its contents and distinguish similar previews by their labels? |
| By app | Open a list beside Open Edge. Select an application to see only its windows in recent focus order. | Does selecting Terminal first make a particular session easier to find? |
| Pinned windows | Give an open window a number from 1 to 9. Press that number while the shortcut list is open to focus it. Closing or unpinning the window frees its number and preserves every other assignment. | Is it worth assigning a number to a window the user returns to throughout the day? |

The study uses a tap of `F6` to return immediately and a hold to browse with the arrow keys. Releasing the key selects the highlighted window. Escape cancels without changing focus history.

### Application grouping in Open Edge

Open Edge keeps one icon per application. Pinning a window in the switcher leaves the application icon and its position unchanged. For example, Terminal has one icon even when the user assigns separate numbers to the x64 and arm64 builds. Both builds remain available in Terminal's window list under their titles and targets.

### Application grouping comparison

The original study compared three proposals with 12 Terminal windows, four Files windows and three browser windows. These mockups predate the decision to keep numbered pins in the switcher.

| Proposal | Selecting an application with several windows | Tradeoff |
|---|---|---|
| Full list | Show numbered pins first, then all remaining windows in recent focus order. | Every window is available immediately. Returning to the last one takes a second click. |
| Quick return | If another application has focus, return to the last window used in this application. If the application already has focus, show its pins, three recent unpinned windows and a link to the full list. | Returning takes one click. Choosing another window can briefly bring the wrong one forward. Right-click opens the full list directly in this study. |
| Pins on the edge | Show numbered window shortcuts beside the application icon. The icon opens the remaining windows with access to the full list. | Frequent windows take one click. Each visible pin uses space and can shift nearby icons. |

Compare returning to the last Terminal from Files with choosing a different build target. Keep the order fixed while the list is open.

## Dialogs and transient windows

The five patterns below are accepted for v1. Ordinary interruptions stay local to the task that requires a decision. The examples follow one journal entry in Notes with Photos open alongside it.

| Surface | Example | Input and dismissal |
|---|---|---|
| Modal dialog | Save changes before closing Field journal | Dim and block only the owning Notes window. Keep Photos usable. Returning to Notes brings the pending question forward. Cancel or Escape returns to the edit. |
| Modeless tool | Find and replace | Keep the tool inside Notes. Let the user edit the journal while the tool is open. Closing it returns focus to the text. |
| Context menu | Insert a date or photo | Open near the pointer or keyboard selection. Keep submenus on screen. Escape closes one level at a time. Clicking outside dismisses the menu. |
| File picker | Attach one photograph | The chosen provider shows the destination application and access scope. Confirming gives Notes read access to the chosen file. Cancelling grants nothing. |
| Trusted permission prompt | Link the Iceland photo folder | After the user requests a link, Basalt identifies Notes, the folder, the requested rights and their lifetime. Declining or pressing Escape leaves the note open without granting access. |

### Choosing a file and linking a folder

Selecting one image in the picker completes the decision for that file. Avoid a second confirmation for the same access. Linking a folder is a separate action because it includes other files and new arrivals. In this example, read access lasts until the user unlinks the folder or closes the note. Ending the grant stops future reads. It cannot recall data the application has already copied.

### Recognizing a trusted request

**Trusted permission prompts occupy the topmost desktop layer.** While a prompt is active, even Always on top windows, menus and notifications stay below it and cannot intercept its input.

The prompt opens from the Basalt symbol in Open Edge. It dims the desktop and takes input only after a user action. Background requests follow the attention policy. Keep the decline action easy to reach and require an explicit choice to grant access.

An application can imitate the artwork. The desktop would need to control composition and input while the prompt is active, derive the requester and scope from the actual request, and provide a user action that applications cannot intercept to verify a pending request. The study illustrates the appearance only. The verification gesture and enforcement contract remain open.

## Workspaces

This study treats a workspace as a set of open windows, their placement and the last focused window. A user can begin with one workspace and add more from the overview. Keep the overview out of the way during ordinary desktop use.

### Display behavior

Basalt Desktop uses **linked displays**. Each workspace spans all connected displays. Switching to Writing brings up the field journal on one display and the survey archive on the other in a single action.

Independent switching and moving entire workspaces between displays are deferred. Moving a layout between portrait, landscape and ultrawide displays would require rules for resizing and rearranging windows. If a display disconnects, the shell recovers individual windows within their existing workspaces.

### Focus and placement

Selecting a workspace restores its last focused window. Routine window switching includes windows on all displays in the current workspace. Numbered pins work across the session. Following a pin to another workspace switches all displays together and focuses the pinned window.

Moving a window requires a separate action. Drag its preview onto a workspace or use the window menu to choose a destination. The pin stays with the window and its label updates to show the new display and workspace. Moving a window to a hidden workspace leaves the current workspace visible.

The study allows users to rename workspaces and remove empty ones. Workspace names and membership describe window placement. They grant no additional access to application data.

## Window placement and persistence

**Desktop GUI v1** remembers where users place windows. Temporary adjustments by the shell preserve those choices. Each application identifies which documents or views it can reopen, and the user chooses which to restore at restart.

### Opening a window

- **First launch.** Use the display where the user initiated the launch. For a keyboard launch, use the display with focus. Center the application's preferred size within the usable area when there is no saved placement.
- **Reopen an application.** Reuse the last window's floating position, size and maximized state on the target display. Keep the floating bounds available for Restore. A minimized window reopens visible.
- **Additional window.** Offset it from the previous window of the same application so both title bars remain accessible. When the offset reaches an edge, try another position on that display. Leave existing windows and split dividers in place.
- **Changed display geometry.** Keep the user's chosen size in logical units where possible. Fit the window within the available area and keep its title bar reachable. A temporary adjustment preserves the original placement.

### Disconnecting a display

Keep the linked workspace intact. Move windows from the missing display onto an available one without changing focus or rearranging windows already there. Remember each displaced window's original display and placement separately. Keep minimized windows minimized and make them reachable from the switcher.

When the same display returns, restore each window that still has a saved return position. Focusing or using a displaced window preserves that position. Moving, resizing, snapping, maximizing or explicitly keeping it on the laptop replaces its placement. Closing it removes it from recovery.

For example, disconnect the display holding Photos and Terminal. Move Terminal on the laptop and leave Photos alone. On reconnect, Photos returns to the external display and Terminal stays on the laptop.

### Restoring a session

Sleep and lock preserve the live session, including numbered pins. At each planned restart, offer a list of eligible windows with none selected by default. An empty selection starts a clear desktop and retains application placement preferences.

For example, Notes can reopen Field journal and Photos can reopen Dawn.png. Terminal ends its live session. The desktop never replays commands. Restore the selected windows in their previous order and placements where available. Keep minimized windows minimized. A newly created window starts without a numbered pin.

Restoring placement grants no access to a document, folder or device. An application must still have the required access or request it through the normal desktop interaction. Pending permission prompts and transient menus expire with the old session.

## Fullscreen behavior study

The proposal separates presentation from input capture. A video can fill a display while Notes receives keyboard input on another display. A game can request relative pointer movement in a window or in fullscreen. Entering fullscreen alone grants no additional input or device access.

| State | What the user sees | How to leave |
|---|---|---|
| Maximized | Inline title bar and application content fill one display. Open Edge can appear over the window. | Restore the previous floating or snapped placement. |
| Borderless fullscreen | Application content fills one display. The title bar and Open Edge stay hidden, including when the pointer touches an edge. | Use the application control or the reserved desktop action. Restore the state from before fullscreen. |
| Captured input | The focused application receives the requested input while capture is active. | Switching focus or invoking the reserved desktop action releases capture. The user explicitly resumes capture. |

Keep the other displays usable within the linked workspace. Focusing Notes leaves fullscreen video playing on its original display. Preserve existing arrangements on the other displays. Any future exclusive display path must preserve the desktop's ability to recover control and show trusted prompts.

### Returning to the desktop

**`Super + Escape` is the reserved recovery chord for Desktop GUI v1.** Pressing `Super + Escape` releases captured pointer input, exits borderless fullscreen, reveals Open Edge, and opens the topmost recovery overlay with options to return to the desktop, resume the application, or force-close a stalled window without waiting for an application response. Plain `Escape` remains available for application actions such as pausing a game.

### Interruptions

The study sends ordinary notifications to history during fullscreen and preserves keyboard focus. After a user requests access, a trusted prompt remains topmost and takes input with capture released. Answering a microphone request returns to the paused game. Only resuming play captures input again.

## Keyboard and mouse defaults

**Desktop GUI v1** uses the keyboard and mouse defaults below. `Super` means the existing system modifier on a keyboard. A tap opens Start on release. Using it in a combination suppresses Start. The dedicated Basalt button remains an open question.

### Arrange windows

| Action | Keyboard | Mouse |
|---|---|---|
| Open the window menu | `Alt + Space` | Click the title bar symbol or right-click unused title space |
| Snap the focused window | `Super + Left` or `Super + Right` | Drag the title to a side and release on the preview |
| Maximize | `Super + Up` | Double-click the title or drag it to the top |
| Restore | `Super + Down` | Double-click a maximized title or drag a snapped title away |
| Minimize a floating window | `Super + Down` | Select Minimize |
| Resize a Flush split | `Super + Shift + Arrow` | Drag the shared edge |
| Request close | `Alt + F4` | Select Close |

**The arrow moves the divider.** Each press moves it by 5% of the display width or height along that axis, subject to both windows' minimum sizes. In a side-by-side split, Right grows the left window and shrinks the right window, whichever window has focus. In a stacked split, Up and Down move the horizontal divider. With four quadrants, the focused window identifies the horizontal segment to adjust. Double-click a divider to center it.

Restore retraces placement one step at a time. A window maximized from a split returns to its side first. A second press restores its floating bounds. Escape during a drag cancels the entire move or resize, including changes to a shared divider.

### Switch windows and workspaces

| Action | Keyboard | Mouse |
|---|---|---|
| Return to the previous window | Tap `Alt + Tab` | Select the window or its entry in Open Edge |
| Browse windows | Hold Alt after pressing Tab, cycle with Tab or Shift + Tab, release Alt to select | Open the switcher from Open Edge and select a window |
| Follow a pin | Press `1` through `9` with the switcher open | Select a pinned window in the switcher |
| Open the workspace overview | `Super + Tab` | Choose Workspaces in Start |
| Switch linked displays together | `Super + Ctrl + Left` or `Super + Ctrl + Right` | Select a workspace in the overview |
| Send a window and stay here | Choose the destination from `Alt + Space` | Choose the destination from the window menu |

Ordinary cycling stays in the active workspace. Following a pin can cross workspaces. Browsing preserves the original focus order until the user commits. Escape dismisses the switcher without changing focus.

### Input ownership

Keep plain number keys, `Ctrl + Arrow`, `Ctrl + Space` and the earlier studies' function keys available to applications during ordinary use. A wheel event goes to the window under the pointer and leaves typing focus where it was. Application controls in shared title bars keep their clicks and drags. The window menu should also be reachable from the keyboard when an application supplies its own chrome.

The reserved fullscreen and input-capture recovery binding for Desktop GUI v1 is `Super + Escape`.

## Proposed component boundaries

For each component, decide three things independently. Does it ship by default? What does it do for the user or other applications? What can replace it, and which capabilities would the replacement need?

| Role | Responsibility | Examples | Replacement scope |
|---|---|---|---|
| Desktop infrastructure | Enforce surface ownership, input routing and trusted interactions | Compositor, display service, trusted permission UI | A compatible desktop implementation must preserve these guarantees |
| Desktop shell | Decide how users arrange windows, launch applications and navigate the session | Window placement, decorations, taskbar or dock, launcher, workspace switcher, status area | Replace the shell or individual parts where a contract exists |
| Provider | Perform a shared operation on request | File picker, notifications, clipboard, search, application associations | Select another compatible provider for that operation |
| Consumer application | Perform a task for the user using granted services | Calculator, text editor, image viewer, package manager, system monitor | Install, remove or choose another application |

An application can fill more than one role. Files is a consumer when browsing a directory. It could also provide a file picker to other applications. A different picker could serve those requests while the user keeps Files as their preferred browser.

### Files and Terminal

The proposed first-party application split gives the current Inspector's Files tab its own file explorer. System Monitor would bring together Services, Tasks and Devices. Settings would manage appearance, default providers and application permissions.

The proposed Terminal is an independent graphical application. It owns tabs, panes, scrollback, selection and the presentation of structured results. The command shell interprets commands and runs pipelines. The desktop shell manages the graphical session. Replacing Terminal should leave both the desktop shell and the Base OS administrative console usable.

Other candidates for the default installation include Package Manager, Text Editor, Calculator, Image Viewer and Screenshot Tool. Which applications ship inside the bundle and which install alongside it as separate packages remains open.

### How a provider should work

Consider **Open in Terminal** from Files.

1. The user selects a folder and chooses **Open in Terminal** from its context menu.
2. Files requests a terminal session from the user's selected provider.
3. The provider receives only the directory access approved for the session. If access is denied, Files keeps the folder open and explains what happened.
4. The desktop focuses the new session. Selecting another provider changes where the next request goes.

The same idea applies to a file picker. An editor opening a single document should receive access to the selected file without gaining access to its parent directory. Cancelling the picker grants nothing.

Names such as `UI.Terminal`, `UI.FilePicker`, `UI.Notifications`, `UI.Clipboard`, `UI.Search` and `UI.OpenWith` are sketches for possible desktop contracts. Provider discovery, capability transfer and failure handling still need design. These names do not identify implemented services or additions to the kernel ABI.

### Guarantees to preserve

- A replacement taskbar should be able to list authorized window titles and icons without gaining access to window contents or raw input.
- Users should be able to distinguish a trusted permission request from an application dialog. Show the requester, resource, requested access and duration, with a clear way to decline.
- Users should be able to inspect and revoke grants. An application that loses access should explain which action is affected.
- Restarting a shell component should preserve unrelated application windows and work wherever possible.

## Visual and interaction studies

The visual starting point is the contrast between flowing lava and the precise geometry of cooled basalt. Explore dark mineral tones, light stone neutrals, restrained accents and subtle depth. Use motion to show where a window goes when it snaps, minimizes or moves between workspaces.

Compare the same tasks in each layout. Keep window contents, text size and screen dimensions constant so differences in navigation and usable space are easy to see.

| Study | What to show | What to decide |
|---|---|---|
| 1. Desktop at rest | Open Edge with Start closed and open | Check how easily users find applications and system status without a separate tray |
| 2. Window chrome | Overlapping Files and Terminal windows with Inline headers, resize edges and snap preview | How users recognize focus, drag a narrow window and switch between floating and tiled arrangements |
| 3. Launch and switch | App search, pinned apps, keyboard switcher and workspace overview | How users distinguish launching an app from returning to a window |
| 4. Files and Terminal | Sidebar, path navigation, file list, context menu, terminal tabs and structured output | How **Open in Terminal** connects the two applications |
| 5. System controls | Quick controls in Start, notifications, Settings and a service recovery message | Which actions fit in Start and which events need attention when Start is closed |
| 6. Access and sessions | File picker, permission request, grant review, lock and login screens | How users identify trusted actions, decline requests and recover from denial |

Across the studies, compare typography, icons, spacing, menus, dialogs and shared controls in light and dark themes. Check keyboard navigation, visible focus, display scaling, reduced motion and touch targets. Show important states with more than colour alone.

## Open design decisions

Resolved for Desktop GUI v1:
- **Multi-window Open Edge click:** Return to the last-used window when another application has focus. A second click while focused or a right-click opens the popover window list.
- **Maximized Open Edge recall:** Lower-left corner dwell and `Super` reveal Open Edge with no separate reveal chord.
- **Default first-party apps:** Shipped as four separate `.bpkg` packages (`basalt.terminal`, `basalt.files`, `basalt.sysmon`, `basalt.settings`).
- **Trusted permission prompt:** Simple Grant and Decline buttons on the topmost overlay (`Escape` declines).
- **Fullscreen and capture recovery chord:** `Super + Escape` releases pointer capture, exits borderless fullscreen, and opens the topmost recovery overlay.

Remaining open decisions:
1. How should applications declare title bar, drag and resize regions, and how much drag space should Inline reserve at narrow widths?
2. How should users select a provider, review its access and recover when it is unavailable?
3. How can a user verify a pending permission request through an action that applications cannot intercept?
4. Which alerts should take precedence when several arrive together, and which should bypass Do Not Disturb?
5. Should users be able to pin a Start folder to Open Edge, or only individual applications?
6. Would a dedicated Basalt button help users reclaim control on touch and controller devices?
7. Should ordinary notifications stay in history across all displays during fullscreen, or appear on another display where the user is working?
