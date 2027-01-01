<div align="center">
  <img src="./brovan_banner.png" alt="Brovan. Run Windows and Linux programs on Windows, Linux and Android." width="100%" />

  <h3>Run Windows games on your PC or phone, and look inside any program while it runs.</h3>

  [![Build](https://img.shields.io/github/actions/workflow/status/AdvDebug/Brovan/build.yml?branch=main&style=flat-square&label=build)](https://github.com/AdvDebug/Brovan/actions/workflows/build.yml)
  [![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

  <b><a href="#get-started">Get started</a></b> &nbsp;·&nbsp; <b><a href="#for-researchers">For researchers</a></b> &nbsp;·&nbsp; <a href="FAQ.md">FAQ</a> &nbsp;·&nbsp; <a href="https://github.com/AdvDebug/Brovan/wiki">Wiki</a>
</div>

<br/>

<table>
  <tr>
    <td width="33%" align="center"><img src="docs/images/silksong.jpg" alt="Hollow Knight: Silksong in Brovan" width="100%" /><br/><sub>Hollow Knight: Silksong</sub></td>
    <td width="33%" align="center"><img src="docs/images/lethal-company.jpg" alt="Lethal Company in Brovan" width="100%" /><br/><sub>Lethal Company</sub></td>
    <td width="33%" align="center"><img src="docs/images/ultrakill.jpg" alt="ULTRAKILL in Brovan" width="100%" /><br/><sub>ULTRAKILL</sub></td>
  </tr>
  <tr>
    <td width="33%" align="center"><img src="docs/images/left-4-dead-2.jpg" alt="Left 4 Dead 2 in Brovan" width="100%" /><br/><sub>Left 4 Dead 2</sub></td>
    <td width="33%" align="center"><img src="docs/images/a-short-hike.jpg" alt="A Short Hike in Brovan" width="100%" /><br/><sub>A Short Hike</sub></td>
    <td width="33%" align="center"><img src="docs/images/vkquake.jpg" alt="vkQuake in Brovan" width="100%" /><br/><sub>vkQuake</sub></td>
  </tr>
</table>

## What is Brovan?

Brovan runs Windows and Linux programs on Windows, Linux and Android. It emulates the kernel a program talks to instead of a whole PC, so there's no virtual machine to set up, and games draw on your real GPU.

Programs run in a sandbox. They can't change your files or go online unless you let them, and the FAQ lists [what it blocks and what it doesn't](FAQ.md#how-does-brovan-sandbox-programs).

> [!NOTE]
> Brovan is in early development, so some games and programs don't run yet. Games with kernel anti-cheat can't run. If something breaks, check the [FAQ](FAQ.md) or [open an issue](https://github.com/AdvDebug/Brovan/issues).

## Get started

### On Windows and Linux

1. Download Brovan for [Windows](https://github.com/AdvDebug/Brovan/releases/download/latest-build/Brovan-win-x64.zip) or [Linux](https://github.com/AdvDebug/Brovan/releases/download/latest-build/Brovan-linux-x64.tar.gz), extract it and open BrovanGUI. If Windows says it protected your PC, click **More info**, then **Run anyway**. The builds aren't signed yet.
2. Follow the welcome screen. On Windows it copies your registry once, after one administrator prompt. On Linux it asks for a [Windows 11 ISO](https://www.microsoft.com/software-download/windows11) instead and takes the system files from it.
3. Click **Install DXVK** when it offers. Most Windows games draw with Direct3D and need it.
4. Drop a game's `.exe` on the window, or click **Add**. Then click **Launch**.

<p align="center"><img src="docs/images/launcher.png" alt="The BrovanGUI library with game covers" width="80%" /></p>

You can also sign in to Steam and Epic in BrovanGUI and download the games you own.

### If a game runs slowly

Hardware acceleration makes the biggest difference, because the game's code then runs directly on your CPU. The Setup page in BrovanGUI shows whether it works, and the FAQ helps [if it doesn't](FAQ.md#how-do-i-make-it-run-faster).

#### Windows

Turn on Windows Hypervisor Platform under *Turn Windows features on or off*, then restart. It's off by default.

#### Linux

Brovan uses KVM, so your user needs access to `/dev/kvm`.

#### Graphics

If your graphics card is the limit, lower Render scale in the game's settings. At 0.5 the game draws a quarter of the pixels, and Brovan enlarges the picture to full size. With AMD FSR 1 as the upscaling filter it stays sharper.

### On Android

Install [the APK](https://github.com/AdvDebug/Brovan/releases/download/latest-build/Brovan-android-arm64.apk), open the app and follow its setup. It needs a Windows 11 ISO for x64 PCs, and the app can open Microsoft's download page for you.

<p align="center"><img src="docs/images/android-not-a-human.jpg" alt="No, I'm Not a Human running in Brovan on an Android phone, with the on-screen Xbox gamepad" width="80%" /></p>

## For researchers

Programs load Microsoft's own DLLs, and Brovan implements the NT kernel and win32k below them. It watches from there, so a program finds no hooks or debug registers. You can trace system calls and API calls live, export them as JSON, CSV or text, and write rules that deny or rewrite single system calls.

The debugger has conditional breakpoints, watchpoints, stepping and snapshots. Ghost patches change the code that runs while the program still reads its original bytes, and network traffic can be captured to PCAP.

<p align="center"><img src="docs/images/debugger.png" alt="Brovan stopped at a breakpoint on NtCreateFile" width="100%" /><br/><sub>A breakpoint on <code>ntdll!NtCreateFile</code>, with the disassembly at that address</sub></p>

<p align="center"><img src="docs/images/api-trace.png" alt="API calls and system calls traced live" width="100%" /><br/><sub>API calls and system calls, traced live</sub></p>

Brovan loads 32-bit and 64-bit PE files, 64-bit ELF files, memory dumps and raw shellcode. Unicorn supports every analysis feature. Windows Hypervisor Platform, KVM and FEX are much faster but leave some of them out.

On a Windows PC a program can still read your files, so analyze malware inside a virtual machine.

The wiki documents [the commands](https://github.com/AdvDebug/Brovan/wiki/Brovan-Usage) and the [architecture](https://github.com/AdvDebug/Brovan/wiki/Architecture), and the FAQ [compares Brovan](FAQ.md#how-does-brovan-compare-to-other-tools) with virtual machines, Wine and Qiling.

## Contributing

A clear report about a game that breaks helps as much as code does. [CONTRIBUTING.md](CONTRIBUTING.md) shows where to start and how to build Brovan.

## Credits

- [Iced](https://github.com/icedland/iced) for disassembly and assembly.
- [Unicorn Engine](https://github.com/unicorn-engine/unicorn) for the core emulator.
- [FEX](https://github.com/FEX-Emu/FEX) for the fast CPU engine on Android.
- [DXVK](https://github.com/doitsujin/dxvk) for Direct3D on top of Vulkan.
- [VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton) for Direct3D 12 on top of Vulkan.
- [AMD FidelityFX FSR 1](https://github.com/GPUOpen-Effects/FidelityFX-FSR) for the upscaling and sharpening filter.
- [Mesa](https://www.mesa3d.org) for Zink, which gives Windows programs OpenGL.
- [clvk](https://github.com/kpet/clvk) and [clspv](https://github.com/google/clspv) for OpenCL, built with [LLVM](https://github.com/llvm/llvm-project), [SPIRV-Tools](https://github.com/KhronosGroup/SPIRV-Tools) and [SPIRV-LLVM-Translator](https://github.com/KhronosGroup/SPIRV-LLVM-Translator).

Thanks to my friends [GittingHubbers](https://github.com/GittingHubbers) for help with the MLFQ scheduler, and [Adam (Zypherion Technologies)](https://github.com/ZypherionTechnologies) for help with various parts of the emulator.

## License

Brovan is licensed under the [MIT License](LICENSE).

The Unicorn patches in [Brovan/native/unicorn](Brovan/native/unicorn) are GPL-2.0, like
[Unicorn](https://github.com/unicorn-engine/unicorn) itself. Brovan's releases include Unicorn, so a release as a whole
is distributed under the GPL-2.0, but Brovan's own code in it stays MIT and can be reused under MIT without Unicorn.
