# Releases

## Prepare

Resolve the [release templates](layout.md#releases-and-distribution) for each version, component, target, and variant. Check the [complete asset list](layout.md#check-a-complete-path-set) before publication, including shared records, checksums, and signatures. Use the same final filenames in downloads, release notes, manifests, and verification commands.

Match the version, target, channel and tag, when present, to the reviewed commit. Resolve the tag to its commit and stop on a mismatch. Identify the [official build](build.md#official-and-local-builds) by run and attempt. Verify each candidate against its recorded digest and any required signature. Verify distribution rights and all required checks. Test the supported installation and upgrade paths with the exact candidate files in an authorized environment.

Write release notes around user-visible changes, compatibility, required migration steps, and known limitations. Include artifact names, checksums, and source revision.

## Plan recovery

Identify the previous working version, recovery trigger, and data restoration steps before rollout. Test recovery on representative state. For irreversible migrations, prepare a validated restore or forward fix.

## Publish and verify

Obtain explicit publication authorization. Recheck the destination, tag and candidate hashes immediately before publication. Stop on an unexpected existing version or asset. Publish the approved files and notes. Download the published assets and verify the file list, hashes and required signatures against the tested copies. Record the release link and result.

On mismatch, pause rollout and flag the affected version. Coordinate withdrawal or recovery with the authorized owner. Identify the cause, verify the correction under a new version, and repeat the download check before resuming.

[Repository instructions](../../AGENTS.md)
