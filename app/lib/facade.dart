/// The node and chat behind a small interface, so widget tests run against a
/// fake without loading the native library. [RustFacade] is the real one:
/// the flutter_rust_bridge bindings over `crates/app-core`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'src/rust/api/chat.dart' as rust;

export 'src/rust/api/chat.dart'
    show
        AppError,
        Attachment,
        AutoDownloadPolicy,
        BackupResult,
        Collision,
        Conversation,
        DeliveryTransport,
        ErrorKind,
        GroupAvatar,
        InterfaceConfig,
        InterfaceSettings,
        InterfaceStatus,
        InviteInfo,
        LastMessage,
        LiveDeliveryMeta,
        MailboxDeliveryMeta,
        Me,
        MediaCacheStats,
        MediaKind,
        MediaTransfer,
        MediaTransferState,
        Medium,
        MemberInfo,
        MemberName,
        Message,
        MessageMeta,
        PasscodeUnlockOutcome,
        Peer,
        PendingMigration,
        Profile,
        QuicConfig,
        QuicState,
        RadioParams,
        RadioState,
        Reaction,
        RestoreResult,
        RnodeConfig,
        Status,
        Transport,
        VaultActiveInfo,
        VaultInspect,
        VaultLockPolicy,
        VaultOsSlot,
        VaultPasscodeKind,
        VaultPasscodeUnlockResult,
        VaultSlotChangeResult,
        VaultState,
        VaultUnlocked,
        WaitingJoin;

/// A message that carries an attachment in local conversation history.
typedef AttachmentMessage = ({String conv, String sender, String messageId});

abstract interface class Facade {
  /// Starts this process's node on [dataDir] (once per process; `name` is
  /// used only when the node is created).
  Future<rust.Me> start(String dataDir, String name);

  /// Gracefully stops the running node in this process so another data
  /// directory can be started or deleted.
  Future<void> stop();

  /// Whether a node is currently running in this process.
  Future<bool> isStarted();

  /// A tick whenever something may have changed: ask again.
  Stream<void> changes();
  Future<rust.Me> me();

  /// Changes this device's display name and broadcasts it to every active
  /// conversation (spec/mls.md §4). Returns the trimmed name.
  Future<String> setName(String name);

  /// Every received member display name (spec/mls.md §4).
  Future<List<rust.MemberName>> names();
  Future<void> join(String token);

  /// Decodes a `msg1:` network invitation for confirmation without dialing.
  Future<rust.InviteInfo> inspectInvite(String token);

  /// Updates an already-joined device's network credential from [token]
  /// without accepting any embedded conversation offer.
  Future<void> reenroll(String token);
  Future<List<rust.Conversation>> conversations();

  /// Conversations asked to join or rejoin, waiting for their admin.
  Future<List<rust.WaitingJoin>> waitingJoins();
  Future<String> create(
    String name, {
    rust.GroupAvatar? avatar,
    bool postQuantum = false,
  });

  /// Sets, changes, or clears a conversation's shared name and avatar (admin
  /// only, spec/mls.md §4). Returns the trimmed name.
  Future<String> setGroupMeta(
    String conv,
    String name, {
    rust.GroupAvatar? avatar,
  });

  /// Replaces a conversation's mailbox list in priority order (admin only,
  /// spec/mls.md §4–§5, spec/mailbox.md §3).
  Future<void> setGroupMailboxes(String conv, List<String> mailboxes);

  /// Re-sends `Join` to every listed mailbox and re-broadcasts the current
  /// `GroupMailboxes` list without bumping its version (admin only,
  /// spec/mls.md §4, spec/mailbox.md §3).
  Future<void> refreshGroupMailboxes(String conv);

  /// Clears any full-mailbox refusal notices for [conv] (admin only).
  Future<void> dismissMailboxFullNotices(String conv);
  Future<String> offer(String conv);

  /// Requests a single-use standard-node (`flags = 0`) network invitation
  /// (`msg1:…`, spec/enroll.md §7), optionally embedding a `chat2:` offer for
  /// [conv] with the same [ttlS].
  Future<String> networkInvite(int ttlS, {String? conv});
  Future<void> accept(String offer);
  Future<List<rust.Message>> history(String conv);
  Future<void> send(String conv, String text);
  Future<void> sendPhoto(String conv, String sourcePath, String caption);
  Future<void> sendVoiceNote(String conv, String sourcePath, String caption);
  Future<void> sendVideo(
    String conv,
    String videoPath, {
    String? posterPath,
    required int width,
    required int height,
    required int durationMs,
    String caption = '',
  });
  Future<String> decodeAudioWav(String sourcePath);
  Future<String> downloadAttachment(AttachmentMessage message);
  Future<rust.MediaTransfer> attachmentStatus(AttachmentMessage message);
  Future<void> cancelAttachment(AttachmentMessage message);
  Future<rust.MediaCacheStats> mediaCacheStats();
  Future<void> mediaCacheClear();
  Future<rust.AutoDownloadPolicy> mediaAutoDownload();
  Future<void> setMediaAutoDownload(rust.AutoDownloadPolicy policy);
  Future<void> retry(String conv, String msg);

  /// Sets, replaces, or removes (`emoji == ''`) this device's emoji reaction on
  /// message ([from], [msg]) in conversation [conv] (spec/mls.md §4).
  Future<void> react(String conv, String from, String msg, String emoji);

  /// Removes a message from this device's local history.
  Future<void> deleteMessage(String conv, String from, String msg);

  /// Marks every message in [conv] so far as seen: its unread count drops
  /// to 0. A tick follows only when that moved the mark, so calling it on
  /// every tick settles.
  Future<void> markRead(String conv);
  Future<void> leave(String conv);

  /// Deletes conversation [conv]: dissolves it if admin, leaves if active
  /// non-admin, and removes all local state and history (spec/mls.md §6).
  Future<void> deleteConversation(String conv);
  Future<void> remove(String conv, String member);
  Future<void> rejoin(String conv);

  /// Rotates this device's MLS leaf encryption key for [conv] (PCS,
  /// spec/mls.md §6).
  Future<void> rotateKey(String conv);

  /// Re-homes [oldTag] into a fresh group administered by this device
  /// (spec/mls.md §5). Pass [recipients] only for archived admin conversations.
  /// The new group has the old one's type, or is post-quantum if [postQuantum].
  /// Returns the new conversation tag (hex).
  Future<String> rehomeConversation(
    String oldTag, {
    List<String>? recipients,
    bool postQuantum = false,
  });

  /// Accepts a received migration notice ([oldTag], [newTag]) without closing
  /// [oldTag] until the new group's Welcome arrives (spec/mls.md §5).
  Future<void> acceptMigration(String oldTag, String newTag);

  /// Dismisses a received migration notice locally so it no longer banners.
  Future<bool> dismissMigration(String oldTag, String newTag);

  /// Re-sends unicast move notices for re-homed conversation [conv] to every
  /// pending old-roster member who has not yet moved over.
  Future<int> resendMigrationOffers(String conv);

  Future<List<rust.Peer>> peers();
  Future<rust.Status> status();
  Future<List<String>> logTail(int lines);

  /// Signals that the host network changed or the app resumed from
  /// background: rebinds ephemeral QUIC sockets and retries dials immediately.
  Future<void> networkChanged();

  /// Pauses or resumes QUIC links and dialers (iOS background lifecycle)
  /// without affecting LoRa radios.
  Future<void> setQuicSuspended(bool suspended);

  /// Registers or updates this device's wake-up push endpoint in memory and
  /// syncs it (with open conversation tags) to the home server over `msg-push/1`.
  Future<void> setPushRegistration(String pushUrl, String authToken);

  /// Clears the active in-memory push registration and best-effort unregisters
  /// from the home server over `msg-push/1`.
  Future<void> clearPushRegistration();

  /// Whether the active push registration and current open conversation tags
  /// have been acknowledged by this device's issuer over `msg-push/1`.
  Future<bool> pushSynced();

  /// The radio media this node holds, from the network it joined.
  Future<List<rust.Medium>> radioMedia();

  /// The saved interfaces: the node configuration's lines, in order.
  Future<List<rust.InterfaceConfig>> interfaces();

  /// The address [interfaceAdd] would choose on [medium] when given none:
  /// the add form shows it.
  Future<int> suggestAddr(String medium);

  /// Adds a radio interface: an RNode reached over [transport] as
  /// [device] (its binding), on [medium] at [txp] dBm, at [addr] or one
  /// app-core chooses. It applies at once; refused without a held medium.
  Future<rust.InterfaceConfig> interfaceAdd(
    String name,
    rust.Transport transport,
    String device,
    String medium,
    int txp,
    int? addr,
  );

  /// Sets radio interface [name] to [settings], at once, in one change.
  Future<rust.InterfaceConfig> interfaceSet(
    String name,
    rust.InterfaceSettings settings,
  );

  /// Removes radio interface [name]; detach its stream first. Refused
  /// while it alone reaches a neighbor messages are owed to.
  Future<void> interfaceRemove(String name);

  /// Attaches the RNode's byte stream to radio interface [name]
  /// (spec/app.md §8): the bytes to write to the RNode. It closes when the
  /// node ends this attachment.
  Stream<Uint8List> radioAttach(String name);

  /// Bytes interface [name]'s RNode sent, for its attached stream.
  Future<void> radioPush(String name, Uint8List bytes);

  /// Detaches interface [name]'s stream: the interface stops.
  Future<void> radioDetach(String name);

  /// Exports an encrypted identity backup file to [outPath] and returns the
  /// generated recovery code and metadata (spec/backup.md).
  Future<rust.BackupResult> exportBackup(String outPath);

  /// Restores an identity backup from [backupPath] into empty [dataDir] using
  /// [passphrase]. Call before [start].
  Future<rust.RestoreResult> importBackup(
    String dataDir,
    String backupPath,
    String passphrase,
  );

  /// Lists saved network/identity profiles under [rootDir].
  Future<List<rust.Profile>> listProfiles(String rootDir);

  /// Registers a new profile slot under [rootDir].
  Future<rust.Profile> createProfile(String rootDir, String label);

  /// Marks profile [id] as active.
  Future<rust.Profile> setActiveProfile(String rootDir, String id);

  /// Renames profile [id]'s display label.
  Future<rust.Profile> renameProfile(String rootDir, String id, String label);

  /// Caches display metadata for profile [id].
  Future<void> updateProfileMeta(
    String rootDir,
    String id, {
    String? deviceName,
    String? networkName,
  });

  /// Discard a restore slot only while its data directory is absent.
  Future<void> discardUnusedProfile(String rootDir, String id);

  /// Deletes profile [id] and its local data directory (refused while running).
  /// Returns the new active profile, or null if no profiles remain.
  Future<rust.Profile?> deleteProfile(String rootDir, String id);

  // ---- Zero-plaintext media playback & export (spec/vault.md §4.3) ---------

  Future<Uint8List> readAttachmentBytes(AttachmentMessage message);
  Future<String> videoStreamUrl(AttachmentMessage message);
  Future<String> audioStreamUrl(
    AttachmentMessage message, {
    required bool decodeWav,
  });
  Future<String> exportAttachmentForShare(AttachmentMessage message);

  // ---- Encrypted backup restore (spec/vault.md §6) -------------------------

  Future<rust.RestoreResult> importBackupEncrypted({
    required String dataDir,
    required String backupPath,
    required String passphrase,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  });

  // ---- Local Vault & App Lock API (spec/vault.md) --------------------------

  Future<rust.VaultInspect> vaultInspect(String dataDir);
  Future<void> vaultSweepLocked(String dataDir);

  Future<Uint8List> vaultFileKeyCreate(String rootDir, String keyAlias);
  Future<Uint8List> vaultFileKeyOpen(String rootDir, String keyAlias);
  Future<void> vaultFileKeyDelete(String rootDir, String keyAlias);

  Future<rust.VaultUnlocked> vaultInitOrMigrateDevice({
    required String dataDir,
    required String name,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  });

  Future<rust.VaultUnlocked> vaultUnlockWithOsKey({
    required String dataDir,
    required String name,
    required bool isBiometric,
    required Uint8List kek,
  });

  Future<rust.VaultPasscodeUnlockResult> vaultUnlockWithPasscode({
    required String rootDir,
    required String dataDir,
    required String name,
    required String passcode,
  });

  Future<rust.VaultActiveInfo> vaultActiveInfo();
  Future<bool> vaultVerifyCurrentPasscode(String passcode);

  Future<rust.VaultSlotChangeResult> vaultEnablePasscode({
    required String passcode,
    required rust.VaultPasscodeKind kind,
    required int timeoutS,
    required bool hideInSwitcher,
    int? wipeAfterFailures,
  });

  Future<rust.VaultActiveInfo> vaultChangePasscode({
    required String currentPasscode,
    required String newPasscode,
    required rust.VaultPasscodeKind newKind,
  });

  Future<rust.VaultSlotChangeResult> vaultCommitDisablePasscode({
    required String currentPasscode,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  });

  Future<rust.VaultSlotChangeResult> vaultCommitBiometricSlot({
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  });

  Future<rust.VaultSlotChangeResult> vaultDisableBiometric();

  Future<rust.VaultActiveInfo> vaultUpdatePolicy({
    required int timeoutS,
    required bool hideInSwitcher,
    int? wipeAfterFailures,
  });

  Future<List<String>> vaultProfileOsAliases(String rootDir, String dataDir);
  Future<List<String>> vaultWipeDir(String rootDir, String dataDir);
}

class RustFacade implements Facade {
  @override
  Future<rust.Me> start(String dataDir, String name) =>
      rust.start(dataDir: dataDir, name: name);
  @override
  Future<void> stop() => rust.stop();
  @override
  Future<bool> isStarted() => rust.isStarted();
  @override
  Stream<void> changes() => rust.changes();
  @override
  Future<rust.Me> me() => rust.me();
  @override
  Future<String> setName(String name) => rust.setName(name: name);
  @override
  Future<List<rust.MemberName>> names() => rust.names();
  @override
  Future<void> join(String token) => rust.join(token: token);
  @override
  Future<rust.InviteInfo> inspectInvite(String token) =>
      rust.inspectInvite(token: token);
  @override
  Future<void> reenroll(String token) => rust.reenroll(token: token);
  @override
  Future<List<rust.Conversation>> conversations() => rust.conversations();
  @override
  Future<List<rust.WaitingJoin>> waitingJoins() => rust.waitingJoins();
  @override
  Future<String> create(
    String name, {
    rust.GroupAvatar? avatar,
    bool postQuantum = false,
  }) => rust.create(name: name, avatar: avatar, postQuantum: postQuantum);
  @override
  Future<String> setGroupMeta(
    String conv,
    String name, {
    rust.GroupAvatar? avatar,
  }) => rust.setGroupMeta(conv: conv, name: name, avatar: avatar);
  @override
  Future<void> setGroupMailboxes(String conv, List<String> mailboxes) =>
      rust.setGroupMailboxes(conv: conv, mailboxes: mailboxes);
  @override
  Future<void> refreshGroupMailboxes(String conv) =>
      rust.refreshGroupMailboxes(conv: conv);
  @override
  Future<void> dismissMailboxFullNotices(String conv) =>
      rust.dismissMailboxFullNotices(conv: conv);
  @override
  Future<String> offer(String conv) => rust.offer(conv: conv);
  @override
  Future<String> networkInvite(int ttlS, {String? conv}) =>
      rust.networkInvite(ttlS: ttlS, conv: conv);
  @override
  Future<void> accept(String offer) => rust.accept(offer: offer);
  @override
  Future<List<rust.Message>> history(String conv) => rust.history(conv: conv);
  @override
  Future<void> send(String conv, String text) =>
      rust.send(conv: conv, text: text);
  @override
  Future<void> sendPhoto(String conv, String sourcePath, String caption) =>
      rust.sendPhoto(conv: conv, sourcePath: sourcePath, caption: caption);
  @override
  Future<void> sendVoiceNote(String conv, String sourcePath, String caption) =>
      rust.sendVoiceNote(conv: conv, sourcePath: sourcePath, caption: caption);
  @override
  Future<void> sendVideo(
    String conv,
    String videoPath, {
    String? posterPath,
    required int width,
    required int height,
    required int durationMs,
    String caption = '',
  }) => rust.sendVideo(
    conv: conv,
    videoPath: videoPath,
    posterPath: posterPath,
    width: width,
    height: height,
    durationMs: durationMs,
    caption: caption,
  );
  @override
  Future<String> decodeAudioWav(String sourcePath) =>
      rust.decodeAudioWav(sourcePath: sourcePath);
  @override
  Future<String> downloadAttachment(AttachmentMessage message) =>
      rust.downloadAttachment(
        conv: message.conv,
        sender: message.sender,
        messageId: message.messageId,
      );
  @override
  Future<rust.MediaTransfer> attachmentStatus(AttachmentMessage message) =>
      rust.attachmentStatus(
        conv: message.conv,
        sender: message.sender,
        messageId: message.messageId,
      );
  @override
  Future<void> cancelAttachment(AttachmentMessage message) =>
      rust.cancelAttachment(
        conv: message.conv,
        sender: message.sender,
        messageId: message.messageId,
      );
  @override
  Future<rust.MediaCacheStats> mediaCacheStats() => rust.mediaCacheStats();
  @override
  Future<void> mediaCacheClear() => rust.mediaCacheClear();
  @override
  Future<rust.AutoDownloadPolicy> mediaAutoDownload() =>
      rust.mediaAutoDownload();
  @override
  Future<void> setMediaAutoDownload(rust.AutoDownloadPolicy policy) =>
      rust.setMediaAutoDownload(policy: policy);
  @override
  Future<void> retry(String conv, String msg) =>
      rust.retry(conv: conv, msg: msg);
  @override
  Future<void> react(String conv, String from, String msg, String emoji) =>
      rust.react(conv: conv, from: from, msg: msg, emoji: emoji);
  @override
  Future<void> deleteMessage(String conv, String from, String msg) =>
      rust.deleteMessage(conv: conv, from: from, msg: msg);
  @override
  Future<void> markRead(String conv) => rust.markRead(conv: conv);
  @override
  Future<void> leave(String conv) => rust.leave(conv: conv);
  @override
  Future<void> deleteConversation(String conv) =>
      rust.deleteConversation(conv: conv);
  @override
  Future<void> remove(String conv, String member) =>
      rust.remove(conv: conv, member: member);
  @override
  Future<void> rejoin(String conv) => rust.rejoin(conv: conv);
  @override
  Future<void> rotateKey(String conv) => rust.rotateKey(conv: conv);
  @override
  Future<String> rehomeConversation(
    String oldTag, {
    List<String>? recipients,
    bool postQuantum = false,
  }) => rust.rehomeConversation(
    oldTag: oldTag,
    recipients: recipients,
    postQuantum: postQuantum,
  );
  @override
  Future<void> acceptMigration(String oldTag, String newTag) =>
      rust.acceptMigration(oldTag: oldTag, newTag: newTag);
  @override
  Future<bool> dismissMigration(String oldTag, String newTag) =>
      rust.dismissMigration(oldTag: oldTag, newTag: newTag);
  @override
  Future<int> resendMigrationOffers(String conv) =>
      rust.resendMigrationOffers(conv: conv);
  @override
  Future<List<rust.Peer>> peers() => rust.peers();
  @override
  Future<rust.Status> status() => rust.status();
  @override
  Future<List<String>> logTail(int lines) => rust.logTail(lines: lines);
  @override
  Future<void> networkChanged() => rust.networkChanged();
  @override
  Future<void> setQuicSuspended(bool suspended) =>
      rust.setQuicSuspended(suspended: suspended);
  @override
  Future<void> setPushRegistration(String pushUrl, String authToken) =>
      rust.setPushRegistration(pushUrl: pushUrl, authToken: authToken);
  @override
  Future<void> clearPushRegistration() => rust.clearPushRegistration();
  @override
  Future<bool> pushSynced() => rust.pushSynced();
  @override
  Future<List<rust.Medium>> radioMedia() => rust.radioMedia();
  @override
  Future<List<rust.InterfaceConfig>> interfaces() => rust.interfaces();
  @override
  Future<int> suggestAddr(String medium) => rust.suggestAddr(medium: medium);
  @override
  Future<rust.InterfaceConfig> interfaceAdd(
    String name,
    rust.Transport transport,
    String device,
    String medium,
    int txp,
    int? addr,
  ) => rust.interfaceAdd(
    name: name,
    transport: transport,
    device: device,
    medium: medium,
    txp: txp,
    addr: addr,
  );
  @override
  Future<rust.InterfaceConfig> interfaceSet(
    String name,
    rust.InterfaceSettings settings,
  ) => rust.interfaceSet(name: name, settings: settings);
  @override
  Future<void> interfaceRemove(String name) => rust.interfaceRemove(name: name);
  @override
  Stream<Uint8List> radioAttach(String name) => rust.radioAttach(name: name);
  @override
  Future<void> radioPush(String name, Uint8List bytes) =>
      rust.radioPush(name: name, bytes: bytes);
  @override
  Future<void> radioDetach(String name) => rust.radioDetach(name: name);
  @override
  Future<rust.BackupResult> exportBackup(String outPath) =>
      rust.exportBackup(outPath: outPath);
  @override
  Future<rust.RestoreResult> importBackup(
    String dataDir,
    String backupPath,
    String passphrase,
  ) => rust.importBackup(
    dataDir: dataDir,
    backupPath: backupPath,
    passphrase: passphrase,
  );
  @override
  Future<List<rust.Profile>> listProfiles(String rootDir) =>
      rust.listProfiles(rootDir: rootDir);
  @override
  Future<rust.Profile> createProfile(String rootDir, String label) =>
      rust.createProfile(rootDir: rootDir, label: label);
  @override
  Future<rust.Profile> setActiveProfile(String rootDir, String id) =>
      rust.setActiveProfile(rootDir: rootDir, id: id);
  @override
  Future<rust.Profile> renameProfile(String rootDir, String id, String label) =>
      rust.renameProfile(rootDir: rootDir, id: id, label: label);
  @override
  Future<void> updateProfileMeta(
    String rootDir,
    String id, {
    String? deviceName,
    String? networkName,
  }) => rust.updateProfileMeta(
    rootDir: rootDir,
    id: id,
    deviceName: deviceName,
    networkName: networkName,
  );
  @override
  Future<void> discardUnusedProfile(String rootDir, String id) =>
      rust.discardUnusedProfile(rootDir: rootDir, id: id);
  @override
  Future<rust.Profile?> deleteProfile(String rootDir, String id) =>
      rust.deleteProfile(rootDir: rootDir, id: id);

  @override
  Future<Uint8List> readAttachmentBytes(AttachmentMessage message) =>
      rust.readAttachmentBytes(
        conv: message.conv,
        sender: message.sender,
        messageId: message.messageId,
      );

  @override
  Future<String> videoStreamUrl(AttachmentMessage message) =>
      rust.videoStreamUrl(
        conv: message.conv,
        sender: message.sender,
        messageId: message.messageId,
      );

  @override
  Future<String> audioStreamUrl(
    AttachmentMessage message, {
    required bool decodeWav,
  }) => rust.audioStreamUrl(
    conv: message.conv,
    sender: message.sender,
    messageId: message.messageId,
    decodeWav: decodeWav,
  );

  @override
  Future<String> exportAttachmentForShare(AttachmentMessage message) =>
      rust.exportAttachmentForShare(
        conv: message.conv,
        sender: message.sender,
        messageId: message.messageId,
      );

  @override
  Future<rust.RestoreResult> importBackupEncrypted({
    required String dataDir,
    required String backupPath,
    required String passphrase,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) => rust.importBackupEncrypted(
    dataDir: dataDir,
    backupPath: backupPath,
    passphrase: passphrase,
    vaultIdHex: vaultIdHex,
    keyAlias: keyAlias,
    osBlob: osBlob,
    kek: kek,
  );

  @override
  Future<rust.VaultInspect> vaultInspect(String dataDir) =>
      rust.vaultInspect(dataDir: dataDir);

  @override
  Future<void> vaultSweepLocked(String dataDir) =>
      rust.vaultSweepLocked(dataDir: dataDir);

  @override
  Future<Uint8List> vaultFileKeyCreate(String rootDir, String keyAlias) =>
      rust.vaultFileKeyCreate(rootDir: rootDir, keyAlias: keyAlias);

  @override
  Future<Uint8List> vaultFileKeyOpen(String rootDir, String keyAlias) =>
      rust.vaultFileKeyOpen(rootDir: rootDir, keyAlias: keyAlias);

  @override
  Future<void> vaultFileKeyDelete(String rootDir, String keyAlias) =>
      rust.vaultFileKeyDelete(rootDir: rootDir, keyAlias: keyAlias);

  @override
  Future<rust.VaultUnlocked> vaultInitOrMigrateDevice({
    required String dataDir,
    required String name,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) => rust.vaultInitOrMigrateDevice(
    dataDir: dataDir,
    name: name,
    vaultIdHex: vaultIdHex,
    keyAlias: keyAlias,
    osBlob: osBlob,
    kek: kek,
  );

  @override
  Future<rust.VaultUnlocked> vaultUnlockWithOsKey({
    required String dataDir,
    required String name,
    required bool isBiometric,
    required Uint8List kek,
  }) => rust.vaultUnlockWithOsKey(
    dataDir: dataDir,
    name: name,
    isBiometric: isBiometric,
    kek: kek,
  );

  @override
  Future<rust.VaultPasscodeUnlockResult> vaultUnlockWithPasscode({
    required String rootDir,
    required String dataDir,
    required String name,
    required String passcode,
  }) => rust.vaultUnlockWithPasscode(
    rootDir: rootDir,
    dataDir: dataDir,
    name: name,
    passcode: passcode,
  );

  @override
  Future<rust.VaultActiveInfo> vaultActiveInfo() => rust.vaultActiveInfo();

  @override
  Future<bool> vaultVerifyCurrentPasscode(String passcode) =>
      rust.vaultVerifyCurrentPasscode(passcode: passcode);

  @override
  Future<rust.VaultSlotChangeResult> vaultEnablePasscode({
    required String passcode,
    required rust.VaultPasscodeKind kind,
    required int timeoutS,
    required bool hideInSwitcher,
    int? wipeAfterFailures,
  }) => rust.vaultEnablePasscode(
    passcode: passcode,
    kind: kind,
    timeoutS: timeoutS,
    hideInSwitcher: hideInSwitcher,
    wipeAfterFailures: wipeAfterFailures,
  );

  @override
  Future<rust.VaultActiveInfo> vaultChangePasscode({
    required String currentPasscode,
    required String newPasscode,
    required rust.VaultPasscodeKind newKind,
  }) => rust.vaultChangePasscode(
    currentPasscode: currentPasscode,
    newPasscode: newPasscode,
    newKind: newKind,
  );

  @override
  Future<rust.VaultSlotChangeResult> vaultCommitDisablePasscode({
    required String currentPasscode,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) => rust.vaultCommitDisablePasscode(
    currentPasscode: currentPasscode,
    keyAlias: keyAlias,
    osBlob: osBlob,
    kek: kek,
  );

  @override
  Future<rust.VaultSlotChangeResult> vaultCommitBiometricSlot({
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) => rust.vaultCommitBiometricSlot(
    keyAlias: keyAlias,
    osBlob: osBlob,
    kek: kek,
  );

  @override
  Future<rust.VaultSlotChangeResult> vaultDisableBiometric() =>
      rust.vaultDisableBiometric();

  @override
  Future<rust.VaultActiveInfo> vaultUpdatePolicy({
    required int timeoutS,
    required bool hideInSwitcher,
    int? wipeAfterFailures,
  }) => rust.vaultUpdatePolicy(
    timeoutS: timeoutS,
    hideInSwitcher: hideInSwitcher,
    wipeAfterFailures: wipeAfterFailures,
  );

  @override
  Future<List<String>> vaultProfileOsAliases(String rootDir, String dataDir) =>
      rust.vaultProfileOsAliases(rootDir: rootDir, dataDir: dataDir);

  @override
  Future<List<String>> vaultWipeDir(String rootDir, String dataDir) =>
      rust.vaultWipeDir(rootDir: rootDir, dataDir: dataDir);
}

/// An error from the facade in plain words, for snack bars and error
/// states: what its kind means, or its own text where the kind says
/// nothing more ([errorDetail] for logs and secondary text).
String errorText(Object e) => switch (e) {
  rust.AppError(kind: rust.ErrorKind.notStarted) =>
    'Tycus is still starting. Try again in a moment.',
  rust.AppError(kind: rust.ErrorKind.notJoined) => 'Join a network first.',
  rust.AppError(kind: rust.ErrorKind.invalidInvitation) =>
    "That invitation isn't valid. Check you copied all of it.",
  rust.AppError(kind: rust.ErrorKind.issuerUnreachable) =>
    "Joined the network, but home can't be reached right now, so the "
        "conversation wasn't joined. Try the invitation again later.",
  _ => errorDetail(e),
};

/// An error's own text, as app-core gave it: for logs, and under
/// [errorText] where there is room.
String errorDetail(Object e) => e is rust.AppError ? e.detail : '$e';

/// A peer's name, when [id] is a peer with one.
String? peerName(String id, List<rust.Peer> peers) {
  for (final p in peers) {
    if (p.id == id && p.name.isNotEmpty) return p.name;
  }
  return null;
}

/// A member's self-asserted chat display name, falling back to its direct peer
/// link name when no `Name` message has arrived yet.
String? chatName(String id, Map<String, String> names, List<rust.Peer> peers) =>
    names[id] ?? peerName(id, peers);

/// Why [raw] isn't a valid device display name (spec/mls.md §4), or null.
/// An empty string returns null when [allowEmpty] is true (so an untouched
/// input field can disable its Submit button without showing an error).
String? displayNameProblem(String raw, {bool allowEmpty = true}) {
  final t = raw.trim();
  if (t.isEmpty) return allowEmpty ? null : 'Enter a name';
  if (RegExp(r'[\x00-\x1F\x7F-\x9F]').hasMatch(t)) {
    return 'No control characters';
  }
  if (utf8.encode(t).length > 32) return 'At most 32 bytes';
  return null;
}

/// Why [raw] isn't a valid shared group name (spec/mls.md §4), or null.
/// An empty string is valid (means unnamed / auto-titled from members).
String? groupNameProblem(String raw) {
  final t = raw.trim();
  if (t.isEmpty) return null;
  if (RegExp(r'[\x00-\x1F\x7F-\x9F]').hasMatch(t)) {
    return 'No control characters';
  }
  if (utf8.encode(t).length > 64) return 'At most 64 bytes';
  return null;
}

/// A member's label inside a conversation:
/// 1. Self (`id == me?.id`): `me.name` (or `me.name (you)` when [markSelf]).
/// 2. Received `Name` from [names], else direct peer link name from [peers].
/// 3. Falls back to [shortId] when unknown.
///
/// Names are self-asserted (spec/mls.md §4), so whenever two distinct members
/// of [members] (including [me]) share a name case-insensitively, another
/// member's label includes its short ID (`Name (ab12…)`).
String displayName(
  String id, {
  required List<String> members,
  Map<String, String> names = const {},
  List<rust.Peer> peers = const [],
  rust.Me? me,
  bool markSelf = false,
}) {
  if (me != null && id == me.id) {
    return markSelf ? '${me.name} (you)' : me.name;
  }
  final base = chatName(id, names, peers);
  if (base == null) return shortId(id);
  final key = base.toLowerCase();
  final participants = {...members, id, if (me != null) me.id};
  var dup = false;
  for (final other in participants) {
    if (other == id) continue;
    final otherName = (me != null && other == me.id)
        ? me.name
        : chatName(other, names, peers);
    if (otherName != null && otherName.toLowerCase() == key) {
      dup = true;
      break;
    }
  }
  return dup ? '$base (${shortId(id)})' : base;
}

/// A conversation's title: its shared name; when unnamed, the other members'
/// names from [names] and [peers], up to three then "+N", with a short id for
/// any without one; "New conversation" when solo; or its own short tag when no
/// other member has a name.
String convTitle(
  rust.Conversation c, {
  List<rust.Peer> peers = const [],
  Map<String, String> names = const {},
  String? me,
}) {
  if (c.name.isNotEmpty) return c.name;
  final others = [
    for (final m in {...c.members, ...c.pendingRehomeMembers})
      if (m != me) m,
  ];
  if (others.isEmpty && me != null) return 'New conversation';
  // Named members first, so the names that say most are the ones shown.
  final named = [for (final m in others) ?chatName(m, names, peers)];
  if (named.isEmpty) return shortId(c.id);
  final unnamed = [
    for (final m in others)
      if (chatName(m, names, peers) == null)
        '${m.length > 6 ? m.substring(0, 6) : m}…',
  ];
  final all = [...named, ...unnamed];
  final shown = all.take(3).join(', ');
  return all.length > 3 ? '$shown +${all.length - 3}' : shown;
}

/// A node id shortened for display.
String shortId(String id) => id.length > 12 ? id.substring(0, 12) : id;
