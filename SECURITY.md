# Security Policy

Brovan runs guest programs in the same host process as itself, its Vulkan forwarding and the host drivers. A
bug that lets a guest touch host memory outside its own address space, affect the host outside its own
process, or get data out past the network policy is a security bug.

## Reporting a vulnerability

Please do not open a public issue for a security bug.

Report it privately through GitHub: open the **Security** tab of this repository and choose **Report a
vulnerability**. Include the Brovan commit or build you used, the host OS, the backend (WHP, KVM or
Unicorn), and a guest program or input that shows the problem.

Fixes go into `main` and the `latest-build` release. Reporters are credited by name in the security advisory
for the fix, unless they ask not to be.

## What is in scope

- Anything a guest controls that makes Brovan, or a host driver Brovan passes it to, corrupt memory or access it
  out of bounds. This covers system call arguments, files the guest writes and then loads, shaders and graphics
  calls. It counts even when the fault is inside the driver, because Brovan is expected to check what it passes
  on. A crash is often the first sign of such a bug.
- A guest that affects the host outside its own process, such as a GPU hang or reset that other host programs
  see.
- A guest that reaches the network past the `--net` policy, directly or through a host service Brovan runs for it.

Not in scope:

- A crash or hang of Brovan that gives the guest nothing it could build on: no access to host memory, to host
  files beyond what a guest can already reach, or to anything outside its own process. A guest can always end
  or stop its own process, so such a bug has no security impact. Please open a public issue for it. If you are
  not sure whether a crash could be part of an exploit chain, report it privately, and it will be moved to an
  issue if it is not.
- A guest reading host files. Guests can read host files by design. Under `--net=none` the network policy
  keeps that data on the machine.
- A guest reaching services on the host's own loopback address under `--net=loopback`, the default. That
  mode gives guests the host's localhost on purpose, and a local service such as a proxy or a DNS resolver
  can pass data on from there. Use `--net=none` to cut guests off from it.
- Bugs reached through a Linux guest program. Linux guest support is not actively maintained at the moment,
  so please open an issue for these. Windows guests are in scope on every host, Linux hosts included.
- A bug in a host driver that Brovan does not reach from guest input. Report it to the driver's vendor.
