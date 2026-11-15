// PrintBridge agent.
//
// Zero dependencies, deliberately. Everything here is Go stdlib plus direct
// Win32 syscalls, which is what keeps the binary at a few MB with no runtime
// to install and no third-party licence obligations of any kind.
//
// Notably absent and NOT needed:
//   - a WebSocket library  (internal/ws implements RFC 6455; ~400 lines)
//   - a PDF library        (internal/print calls the OS renderer)
//   - golang.org/x/sys     (syscall.NewLazyDLL covers every Win32 call used)
module printbridge/agent

go 1.27
