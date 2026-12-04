# Windows service (scaffold)

This directory will contain the native Windows 11 privileged service responsible for privacyFox WFP policy management.

Planned implementation:
- Rust (preferred) or C++ Win32 service.
- Named-pipe IPC with strict ACL/authz and versioned allowlisted operations.
- WFP provider/sublayer/filter lifecycle with transactional updates and crash-resilient recovery.
- No arbitrary command execution.

Current status: scaffold only. No WFP/service enforcement is implemented yet.
