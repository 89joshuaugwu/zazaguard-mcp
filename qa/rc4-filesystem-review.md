# RC4 filesystem review checkpoint

Reviewed toolkit commit `c5e1a626ffaaa05edd9260b6b80369bbf430da4b`. Both its [toolkit checks](https://github.com/89joshuaugwu/zazaguard-mcp/actions/runs/47632523564) and [security preflight](https://github.com/89joshuaugwu/zazaguard-mcp/actions/runs/47632523566) passed.

## Directory identity during discovery

In lib/project.mjs, Linux enumerates through an opened directory descriptor. Windows and macOS enumerate a pathname. The surrounding directory identity checks establish the path observed before and after enumeration. They do not establish the identity of the directory actually enumerated if that pathname changes concurrently and is restored. Later checks on each candidate file narrow what can enter the returned list. File content reads have separate checks in lib/files.mjs.

This is an unresolved authorization question from source review. No outside-root file content or filename disclosure was demonstrated. The existing replaced-root test changes the root before a call and does not settle this case. Before sign-off, check the guarantees of native enumeration, review every output including exclusion counts, and verify safe behavior on native Windows and macOS. If the runtime cannot establish the necessary guarantee, document and test a restricted fallback that preserves authorized explicit-file review.

No runtime changes or release approval are recorded by this checkpoint.

## Candidate correction

Windows and macOS discovery now runs once per request in a dedicated process executing the installed Node helper with a fixed argument layout, bounded time and output, and no inherited Node loader options. It enters each directory, checks the current directory identity against the parent's observed child identity and enumerates dot. Linux retains descriptor-relative enumeration. Both paths check directory identity and change time after enumeration. Directory changes or unavailable identities make broad scanning incomplete. Project metadata and file-content reads retain their independent checks. Review applies to ordinary supported local filesystems; hostile OS, network filesystem identity emulation and administrator-level interference are outside the guarantee.
