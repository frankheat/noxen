<p align="center">
  <img src="assets/logo.svg" width="400">
</p>

noxen is a tool for inspecting how the components of an Android app communicate at
runtime. It uses [Frida](https://frida.re) to hook Java methods in the target process,
so you can inspect and change captured Intents and content provider calls before
the app continues, or drop them.

<p align="center">
  <img src="https://img.shields.io/badge/python-3.10+-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-GPLv3-green" alt="License: GPLv3">
  <a href="https://blackhat.com/europe/arsenal/schedule/#noxen-android-interception-tool-for-component-communication-and-attack-surface-mapping-55953"><img src="https://img.shields.io/badge/Black%20Hat%20Arsenal-Europe%202026-007ec6" alt="Black Hat Arsenal: Europe 2026"></a>
</p>

![noxen Home tab](assets/screenshots/home.png)

## What you can do

- **Hold and edit Intents.** Inspect a captured Intent, edit fields such as its
  action, data and supported extras, then forward or drop it.
- **Search History.** Review captured Intents and provider calls, including calls
  that continued without pausing.
- **Inspect provider calls.** Hold outgoing and supported incoming calls, edit
  supported arguments, and inspect query results. Replace a Cursor when noxen can
  read its full table within the capture limits.
- **Follow a value.** Record related Java calls, such as SQL queries, file opens and
  WebView loads, without stopping them.
- **Send your own requests.** Start activities, send broadcasts and call content
  providers from an app already running on the device.
- **Inspect the app.** Review its signers, permissions and exported components.
- **Drive noxen from an AI client.** Share the session with an MCP client.

Captures, filters and requests are saved in a `.noxen` project file.

## Installation

You need Python 3.10 or later, a terminal with true color and Unicode support, and an
Android device or emulator running `frida-server`. On Windows, use
[Windows Terminal](https://apps.microsoft.com/detail/9n0dx20hk701).

Install the Frida Python package with the same version as `frida-server` on the
device, then install noxen:

```bash
pip install frida==17.7.3
git clone https://github.com/frankheat/noxen.git
cd noxen
pip install .
```

noxen has been tested with Frida 16.6.6 and 17.7.3. To also install `noxen-analyze`,
which generates hooks from an APK, add the analysis extra:

```bash
pip install ".[analyze]"
```

## Usage

```bash
noxen
```

In **Home**, select the device, a mode and the target app, then choose **Connect**.
noxen opens a new project in the current directory; `noxen --project session.noxen`
reopens one, and `noxen --new-project session` creates a named one.

Open **Settings → Keyboard → Configure shortcuts** to change key assignments. **Record** reads
the combination received by noxen; if the terminal handles it first, choose another
combination. Changes apply immediately after **Apply** and persist across projects.
Typing, navigation and clipboard keys remain reserved, as does Ctrl+C for Quit.

![Intercept tab](assets/screenshots/intercept.png)

![History tab](assets/screenshots/history.png)

## Documentation

The full documentation is at **https://frankheat.github.io/noxen-docs/**:

- [Quick start](https://frankheat.github.io/noxen-docs/quick-start/)
- [Keyboard shortcuts](https://frankheat.github.io/noxen-docs/keyboard-shortcuts/)
- [Troubleshooting](https://frankheat.github.io/noxen-docs/troubleshooting/)
- [Intercept provider calls](https://frankheat.github.io/noxen-docs/intercept/#intercept-provider-requests)

[noxen playground](https://github.com/frankheat/noxen-playground) is a companion
Android app for controlled tests.

## Development

Install noxen in editable mode with `pip install -e .`. Importable code lives in
`src/noxen/`.

Run the tests with each Frida version you support:

```bash
python -m compileall -q src/noxen
PYTHONPATH=src python -m unittest discover -s tests
```

After changing an agent source file, rebuild the Frida bundles and the packaged
runtime copies. Commit the generated files with the source changes.

```bash
npm install
npm run build
```

## License

noxen is released under the [GNU General Public License v3.0](LICENSE).
