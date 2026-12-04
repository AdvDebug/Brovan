# Security Policy

Brovan runs Windows programs inside its own process on your machine. It treats those programs, and everything they
write or call, as untrusted. It also treats files it reads for you as untrusted, like Windows install media or a
DXVK download, even when you picked them. You, your machine, the command line and Brovan's own files and settings
are trusted.

A security bug is a way for a guest program, or one of those files, to get past one of the limits below while the
options that set that limit are in place.

## Reporting a security bug

Please don't open a public issue, discussion or pull request for a security bug. Report it privately instead. Open
the **Security** tab of this repository and choose **Report a vulnerability**.

It helps to include these.

- The Brovan commit or `latest-build` you used.
- Your host OS, the backend (WHP, KVM or Unicorn), and for a graphics bug the GPU and driver version.
- The options the problem needs, like `--net=full`, `--net-allow`, `--backend` or a Steam approval.
- A program or input that shows the problem, and what it gets the guest.

Please send one bug per report and keep attachments small.

## What Brovan protects

A guest program, or a file Brovan reads for you, shouldn't be able to do any of these. A fault inside a driver or
native library counts only under the driver rules below.

- **Brovan's memory.** Read or write memory that belongs to Brovan instead of the guest, such as Brovan's heap, its
  stacks, or driver memory the guest was never given. An out-of-bounds copy in a system call handler is one
  example. Any input counts, including system calls, files the guest writes and then loads, shaders, graphics
  calls, emulated devices, and install media or downloads that Brovan parses.
- **Code execution in Brovan.** Run code of its choosing outside the emulated CPU, for example by overwriting a
  return address or a function pointer in Brovan's memory. Guest code normally runs only on the emulated CPU or
  inside the hypervisor's virtual machine.
- **Brovan's addresses.** Learn where something is in Brovan's memory, such as a heap, stack or library address
  that shows up in guest memory or in the result of a call. That defeats address randomization and helps the rest
  of an exploit chain.
- **Your files.** Create, change or delete a file on your machine outside `VirtualFS`, the folder next to Brovan
  that holds the guest's drives. Reading is covered under "Not security bugs".
- **Your network.** Send or receive data with an address that `--net` and `--net-allow` don't allow, either through
  its own sockets or through a service Brovan runs for it. Brovan resolves names and runs the Steam client only
  under `--net=full`.
- **Your Steam account.** Act as a Steam app on your account, with that app's cloud saves, achievements, items and
  sign-in tickets, when Steam didn't install the app and you didn't approve it for that folder.
- **Your machine.** Crash your operating system, or hang or reset your GPU through a driver fault so that other
  programs lose it.

## Graphics drivers

Brovan passes guest graphics calls to your Vulkan driver. Drivers trust their callers and often don't check what
they're given, so Brovan has to check first.

A driver fault is Brovan's bug in these cases.

- Brovan passed on a call that Vulkan's valid usage rules forbid, like an index past the end of a table, a handle
  of the wrong kind or a size past the end of a buffer.
- Brovan built the bad input itself, for example while translating a call or a shader.
- The same input faults drivers from more than one vendor because of how Brovan uses them.

If Brovan passed a valid call and only one driver fails, the same way it would for a native program, that's the
driver's bug. Please report it to the vendor. Once they fix or publish it, a public issue that links their report is
welcome, so Brovan can work around it. The same goes for the other native libraries Brovan loads.

## Not security bugs

- **A crash or hang that gives the guest nothing to build on.** A program can always crash itself. Please open a
  public issue. If you aren't sure whether a crash could be part of an exploit chain, report it privately, and it
  moves to an issue if it isn't.
- **Using up memory, CPU time, disk space or the GPU,** like a valid shader that never ends, even when Brovan uses
  more than a native program would. These are still bugs, so please open a public issue.
- **Reading your files.** Guests can read host files by design. With `--net=none` and no `--net-allow` address, what
  they read stays on your machine. With `--net=full`, or a `--net-allow` address off your machine, a guest can send
  what it reads to any address it's allowed to reach.
- **Your localhost under `--net=loopback`, the default.** That mode gives guests your localhost on purpose, and a
  local service like a proxy or a DNS resolver can pass data on from there. Use `--net=none` to cut that off.
- **A program in a folder you approved for Steam.** The approval covers the whole folder, as the approval question
  says.
- **Users, privileges, integrity levels and AppContainer inside the guest.** Brovan models some of them so programs
  run, but doesn't enforce them. Gaining rights inside the guest isn't a security bug.
- **Linux guest programs.** Linux guest support isn't actively maintained right now, so please open an issue. A bug
  that a Windows guest can also reach is in scope. Windows guests are in scope on every host, Linux and Android
  included.

## After you report

Reports are checked against the current `main`. A confirmed bug is fixed in `main` and in the `latest-build`
release, and a security advisory is published once the fix is out. You're credited by name in the advisory unless
you'd rather not be. Whether a confirmed bug also gets a CVE depends on what it lets an attacker do. Problems listed
under "Not security bugs" never get one. Please keep the details private until the advisory is published.
