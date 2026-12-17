# JA4+ Plugin for Wireshark <!-- omit from toc -->

This Wireshark plugin implements JA4+, a fingerprinting methodology for network traffic analysis. It extracts JA4+ fingerprints for multiple protocols, including TLS, SSH, and TCP, directly within Wireshark, enabling efficient identification and classification of traffic. This plugin is useful for security research, threat detection, and network traffic investigation.

For more details on JA4+ and its implementations in other open-source tools (Zeek), see the [main JA4+ README](../README.md).

## Table of Contents <!-- omit from toc -->

- [Binaries](#binaries)
  - [Release Assets](#release-assets)
  - [Supported Wireshark Versions](#supported-wireshark-versions)
- [Building](#building)
  - [Building Against an Installed Wireshark](#building-against-an-installed-wireshark)
- [Installing JA4+ Plugin](#installing-ja4-plugin)
  - [Installing Wireshark](#installing-wireshark)
    - [Linux](#linux)
    - [macOS](#macos)
    - [Windows](#windows)
    - [tshark](#tshark)
  - [Installing the Plugin](#installing-the-plugin)
- [Usage](#usage)
  - [Viewing JA4+ Fingerprints in Wireshark](#viewing-ja4-fingerprints-in-wireshark)
  - [Using `tshark` for Command-Line Analysis](#using-tshark-for-command-line-analysis)
- [Configuration](#configuration)
  - [Adding JA4+ Columns in Wireshark](#adding-ja4-columns-in-wireshark)
    - [Method 1: Using Wireshark Preferences UI](#method-1-using-wireshark-preferences-ui)
    - [Method 2: Editing the Preferences File Directly](#method-2-editing-the-preferences-file-directly)
  - [Available Preferences](#available-preferences)
    - [Usage in TShark](#usage-in-tshark)
- [Using a Key File for TLS Decryption](#using-a-key-file-for-tls-decryption)
- [Testing](#testing)
  - [Running the Regression Suite](#running-the-regression-suite)
  - [Regenerating Expected Output](#regenerating-expected-output)
- [Creating a Release](#creating-a-release)
- [License](#license)

## Binaries

Download the latest JA4+ Wireshark plugin binaries from the [Releases](https://github.com/FoxIO-LLC/ja4/releases) page.

### Release Assets

Each `wireshark-vX.Y.Z` release includes binaries for both Wireshark series. Choose the asset that matches your Wireshark major and minor version, operating system, and architecture.

| Platform | Wireshark 5.0.x | Wireshark 4.6.x |
|---|---|---|
| Linux x86-64 | `ja4-ws5.0-linux-x86_64.so` | `ja4-ws4.6-linux-x86_64.so` |
| macOS arm64 | `ja4-ws5.0-macos-arm64.so` | `ja4-ws4.6-macos-arm64.so` |
| Windows x64 | `ja4-ws5.0-windows-x64.dll` | `ja4-ws4.6-windows-x64.dll` |

### Supported Wireshark Versions

Wireshark 5.0.x is recommended. Wireshark 4.6.x remains supported. Use the latest patch release of either series.

## Building

On Linux or macOS, run the matching script from the repository root.

```sh
./wireshark/build-scripts/linux_build.sh v5.0.0  # Debian or Ubuntu
./wireshark/build-scripts/macos_build.sh v5.0.0  # macOS with Xcode tools and Homebrew
```

Use a 4.6 release tag such as `v4.6.10` if you run Wireshark 4.6.x. The script prints the path to `ja4.so`. Follow the [installation instructions](#installing-the-plugin) to use it with Wireshark.

On Linux distributions other than Debian or Ubuntu, install the build dependencies first and run the script with `JA4_SKIP_DEPS=1`.

### Building Against an Installed Wireshark

If Wireshark's development files are installed already, `out_of_tree.sh` builds only the plugin, without building Wireshark.

On Debian and Ubuntu, install the development packages first. `wireshark-dev` provides the CMake package files used by the script, and `libxxhash-dev` provides a library those files link against that `wireshark-dev` doesn't install.

```sh
sudo apt install wireshark-dev libxxhash-dev
```

Run these commands from the repository root.

```sh
cd wireshark/build-scripts
./out_of_tree.sh
```

Install the resulting `wireshark/build-scripts/build/ja4.so` as described in [Installing the Plugin](#installing-the-plugin).

## Installing JA4+ Plugin

### Installing Wireshark

Install a [supported Wireshark version](#supported-wireshark-versions).

#### Linux

Install it using your package manager (the name of the package `wireshark` or `wireshark-qt` depends on the distribution). For example, on Ubuntu:

```sh
sudo apt install wireshark
```

#### macOS

[Download](https://www.wireshark.org/download.html) and install Wireshark.

#### Windows

[Download](https://www.wireshark.org/download.html) and install Wireshark.

#### tshark

You can use the `tshark` CLI tool as well. Refer to [Installing tshark](../README.md#installing-tshark) in the main readme for installation instructions.

### Installing the Plugin

1. Check your Wireshark version in **About Wireshark** or with `tshark --version` and select the matching asset.
2. Open **About Wireshark → Folders** or run `tshark -G folders`. Use the `epan` subdirectory of **Personal Plugins** or **Global Plugins**. Create `epan` if needed.
3. Copy the file there as `ja4.so` on Linux or macOS, or `ja4.dll` on Windows. Restart Wireshark and confirm it appears under **About Wireshark → Plugins** or in `tshark -G plugins`.

Common global paths for the `epan` directory are shown below.

| Platform | Wireshark 5.0.x | Wireshark 4.6.x |
|---|---|---|
| Linux | `/usr/lib/wireshark/plugins/5.0/epan` | `/usr/lib/wireshark/plugins/4.6/epan` |
| macOS | `/Applications/Wireshark.app/Contents/PlugIns/wireshark/5-0/epan` | `/Applications/Wireshark.app/Contents/PlugIns/wireshark/4-6/epan` |
| Windows | `C:\Program Files\Wireshark\plugins\5.0\epan` | `C:\Program Files\Wireshark\plugins\4.6\epan` |

On Debian and Ubuntu the global path may start with `/usr/lib/x86_64-linux-gnu/wireshark`. If the macOS loader reports missing Homebrew libraries, install `glib` and `xxhash` with `brew install glib xxhash`.

## Usage

### Viewing JA4+ Fingerprints in Wireshark

Once the plugin is installed, you can view **JA4+ fingerprints** directly in Wireshark.  

1. Open Wireshark and start capturing or load a PCAP file.
2. Apply a display filter to only show packets with JA4+ fingerprints, e.g.:  
   ```
   ja4.ja4t || ja4.ja4s
   ```
3. Add JA4+ fields as **custom columns** for better visibility (see [Configuration](#configuration)).
4. Click on a packet to inspect the **JA4+ fields** in the **Packet Details pane**.

**Example Screenshot:**  
![JA4](./screenshot.png)  

---

### Using `tshark` for Command-Line Analysis

Wireshark’s command-line counterpart, **tshark**, can also extract JA4+ fingerprints from a capture file:

For example, to display JA4+ fingerprints along with stream index, IP addresses, and ports, run:

```sh
tshark -r pcap/tls-sni.pcapng -Y "tls.handshake.ja4" -T fields -e tcp.stream -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tls.handshake.ja4

```

**Example output:**

```txt
0       192.168.1.168   142.251.16.94   50112   443     t13d1516h2_8daaf6152771_e5627efa2ab1
        192.168.1.168   142.251.163.147                 q13d0310h3_55b375c5d22e_cd85d2d88918
        192.168.1.168   172.253.122.84                  q13d0310h3_55b375c5d22e_cd85d2d88918
1       192.168.1.168   142.251.163.147 50113   443     t13d1516h2_8daaf6152771_e5627efa2ab1
2       192.168.1.168   172.253.122.84  50114   443     t13d1516h2_8daaf6152771_e5627efa2ab1
        192.168.1.168   142.251.16.95                   q13d0310h3_55b375c5d22e_cd85d2d88918
3       192.168.1.168   142.251.16.95   50115   443     t13d1516h2_8daaf6152771_e5627efa2ab1

```

## Configuration

JA4+ fields are found under `ja4.*` in Wireshark. These fields represent different variations of the JA4+ fingerprinting method:

| **JA4+ Type** | **Field Name** |
|--------------|--------------|
| **JA4** (TLS Client Hello) | `tls.handshake.ja4` |
| **JA4S** (TLS Server Hello) | `ja4.ja4s` |
| **JA4H** (HTTP Client) | `ja4.ja4h` |
| **JA4L** (Latency Client) | `ja4.ja4l` |
| **JA4LS** (Latency Server) | `ja4.ja4ls` |
| **JA4X** (X509 Certificate) | `ja4.ja4x` |
| **JA4SSH** (SSH Traffic) | `ja4.ja4ssh` |
| **JA4T** (TCP Client) | `ja4.ja4t` |
| **JA4TS** (TCP Server) | `ja4.ja4ts` |
| **JA4D** (DHCP) | `ja4.ja4d` |

### Adding JA4+ Columns in Wireshark

To make it easier to identify and sort JA4+ fingerprints, you can add them as **custom columns** in Wireshark.  

#### Method 1: Using Wireshark Preferences UI

1. Open **Wireshark** and go to:  
   **Edit** → **Preferences...** → **User Interface** → **Columns**  
2. Click **Add**, then specify the field name (e.g., `ja4.ja4t` for JA4T).  
3. Repeat for all JA4+ fields you want to track.  
4. Click **OK** and restart Wireshark if necessary.

![Config](./column-config.png)

#### Method 2: Editing the Preferences File Directly

Alternatively, you can manually modify Wireshark's **preferences file** using a text editor.

1. Open the preferences file in a text editor. The file is located at:
   - **Linux/macOS:** `~/.config/wireshark/preferences`
   - **Windows:** `%APPDATA%\Wireshark\preferences`
2. Locate the section labeled **"User Interface: Columns"** and add the following lines:

   ```txt
   "JA4T", "%Cus:ja4.ja4t:0:R",
   "JA4TS", "%Cus:ja4.ja4ts:0:R",
   "JA4", "%Cus:tls.handshake.ja4:0:R",
   "JA4S", "%Cus:ja4.ja4s:0:R",
   "JA4H", "%Cus:ja4.ja4h:0:R",
   "JA4L", "%Cus:ja4.ja4l:0:R",
   "JA4LS", "%Cus:ja4.ja4ls:0:R",
   "JA4X", "%Cus:ja4.ja4x:0:R",
   "JA4SSH", "%Cus:ja4.ja4ssh:0:R"
   "JA4D", "%Cus:ja4.ja4d:0:R"
   ```

3. Save the file and restart Wireshark.

### Available Preferences

The JA4+ plugin provides a preference option that controls how certain fingerprint fields are formatted.

- `omit_ja4h_zero_sections`:  
  If enabled, the plugin omits zeroed JA4H fingerprint sections (`000000000000`) when cookie-related fields are missing.  
  This makes JA4H output more compact when cookies are not present.

#### Usage in TShark

To enable this option in `tshark`, use the `-o` flag:

```bash
tshark -o ja4.omit_ja4h_zero_sections:true -r capture.pcap -Y ja4 -T fields -e ja4.ja4h
```

## Using a Key File for TLS Decryption

Key log files can be generated by **browsers** (e.g., Firefox, Chrome) or **servers** running OpenSSL-based software. The file must be captured during traffic recording for decryption to work.

In Wireshark, go to **Edit** -> **Preferences** -> **Protocols** -> **TLS**, and change the **(Pre)-Master-Secret log filename** field.

For details on generating an SSL key log file, see:  
[Wireshark Wiki: Using the (Pre)-Master-Secret Log File](https://wiki.wireshark.org/TLS#using-the-pre-master-secret)

**Note:**

- Works for TLS 1.3 only with session keys; PFS may prevent decryption.
- You can embed the TLS key log file in a capture file: `editcap --inject-secrets tls,keys.txt in.pcap out-dsb.pcapng`

## Testing

### Running the Regression Suite

Install Wireshark and the matching JA4+ plugin. With `tshark` and `editcap` from that installation on your `PATH`, run the tests from the repository root.

```sh
cd wireshark/test
pytest
```

The tests compare fingerprint output from the [`pcap`](../pcap/) captures with checked-in expectations.

### Regenerating Expected Output

Use the generator when deliberately updating the expected fingerprint output. Run it with the matching TShark and plugin, then review the fixture diff. Pass one or more PCAP file paths to regenerate only those snapshots. With no arguments, the script regenerates all snapshots.

```sh
cd wireshark/test
./generate-output-files.sh ../../pcap/tls-alpn-h2.pcap
```

## Creating a Release

Push a `wireshark-vX.Y.Z` tag to publish a plugin release for both supported Wireshark series.

```sh
git tag wireshark-v0.1.1
git push origin wireshark-v0.1.1
```

## License

See the [Licensing](../README.md#licensing) section in the repo root. We are committed to work with vendors and open source projects to help implement JA4+ into those tools. Please contact john@foxio.io with any questions.

Copyright (c) 2024, FoxIO
