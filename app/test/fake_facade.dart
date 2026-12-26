import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:tycus/facade.dart';

/// A facade in memory: tests set its state, call [tick], and read [calls].
class FakeFacade implements Facade {
  final _ticks = StreamController<void>.broadcast();
  final calls = <String>[];

  Me meValue = const Me(id: 'aa11bb22cc33dd44', name: 'phone');
  Status statusValue = statusWith(const []);
  List<Conversation> convs = [];
  Map<String, List<Message>> histories = {};
  List<Peer> peerList = [];
  List<MemberName> nameList = [];

  /// Runs on `join`, before it returns.
  void Function(String token)? onJoin;

  /// Runs on `inspectInvite`, returning the token summary (or throw).
  Future<InviteInfo> Function(String token)? onInspectInvite;

  /// Runs on `reenroll`, before it returns.
  void Function(String token)? onReenroll;

  /// Runs on `networkInvite`, returning the minted token (or throw).
  Future<String> Function(int ttlS, String? conv)? onNetworkInvite;

  /// Runs on `setName`, before it updates [meValue] (throw to simulate failure).
  void Function(String name)? onSetName;
  void Function(String conv, List<String> mailboxes)? onSetGroupMailboxes;
  void Function(String conv)? onRefreshGroupMailboxes;

  /// Runs on `send`, before it succeeds (throw to simulate a refusal).
  void Function(String conv, String text)? onSend;

  /// Runs on `sendPhoto`, before it succeeds (throw to simulate a refusal).
  void Function(String conv, String path, String caption)? onSendPhoto;

  /// Runs on `sendVoiceNote`, before it succeeds (throw to simulate a refusal).
  void Function(String conv, String path, String caption)? onSendVoiceNote;

  /// Runs on `sendVideo`, before it succeeds (throw to simulate a refusal).
  void Function(
    String conv,
    String videoPath,
    String? posterPath,
    int width,
    int height,
    int durationMs,
    String caption,
  )? onSendVideo;

  /// Runs on `decodeAudioWav`, returning the decoded WAV path (or throw).
  Future<String> Function(String sourcePath)? onDecodeAudioWav;

  /// Runs on `downloadAttachment`, returning the local cached path (or throw).
  Future<String> Function(AttachmentMessage message)? onDownloadAttachment;

  /// Runs on `react`, before it succeeds (throw to simulate failure).
  void Function(String conv, String from, String msg, String emoji)? onReact;

  /// Runs on `deleteMessage`, before it succeeds (throw to simulate failure).
  void Function(String conv, String from, String msg)? onDeleteMessage;

  /// Optional result returned by `exportBackup`.
  BackupResult? exportBackupResult;

  /// Runs on `importBackup` (return result or throw to simulate failure).
  RestoreResult Function(String dataDir, String backupPath, String passphrase)?
  onImportBackup;

  /// In-memory saved profiles for widget tests.
  List<Profile> profileList = [];
  int _nextProfileId = 1;
  bool started = false;
  bool enforceStarted = false;
  String? startedDir;
  void Function(String dataDir, String name)? onStart;
  void Function()? onStop;

  /// Thrown by `stop`, leaving the node started.
  Object? stopError;
  void Function(String dataDir)? onDeleteProfile;

  void _requireStarted() {
    if (enforceStarted && !started) {
      throw const AppError(
        kind: ErrorKind.notStarted,
        detail: "the node isn't started",
      );
    }
  }

  MediaCacheStats mediaCacheStatsValue = MediaCacheStats(
    bytes: BigInt.zero,
    files: 0,
    maxBytes: BigInt.from(512 * 1024 * 1024),
  );
  AutoDownloadPolicy autoDownloadPolicyValue = AutoDownloadPolicy.anyIp;
  final Map<AttachmentMessage, MediaTransfer> transferStates = {};

  void tick() => _ticks.add(null);

  @override
  Future<Me> start(String dataDir, String name) async {
    calls.add('start $name');
    onStart?.call(dataDir, name);
    started = true;
    startedDir = dataDir;
    meValue = Me(id: meValue.id, name: name.isEmpty ? meValue.name : name);
    return meValue;
  }

  @override
  Future<void> stop() async {
    calls.add('stop');
    if (stopError case final e?) throw e;
    started = false;
    startedDir = null;
    onStop?.call();
  }

  @override
  Future<bool> isStarted() async => started;

  @override
  Stream<void> changes() {
    _requireStarted();
    return _ticks.stream;
  }

  @override
  Future<Me> me() async {
    _requireStarted();
    return meValue;
  }
  @override
  Future<String> setName(String name) async {
    final clean = name.trim();
    calls.add('setName $clean');
    onSetName?.call(clean);
    meValue = Me(id: meValue.id, name: clean);
    tick();
    return clean;
  }

  @override
  Future<List<MemberName>> names() async => nameList;
  @override
  Future<void> join(String token) async {
    calls.add('join $token');
    onJoin?.call(token);
    tick();
  }

  @override
  Future<InviteInfo> inspectInvite(String token) async {
    calls.add('inspectInvite $token');
    if (onInspectInvite != null) {
      return onInspectInvite!(token);
    }
    return const InviteInfo(
      issuer: 'ff00ff00ff00ff00',
      isAdmin: true,
      hasOffer: false,
    );
  }

  @override
  Future<void> reenroll(String token) async {
    calls.add('reenroll $token');
    onReenroll?.call(token);
    tick();
  }

  @override
  Future<List<Conversation>> conversations() async => convs;

  List<WaitingJoin> waiting = const [];
  @override
  Future<List<WaitingJoin>> waitingJoins() async => waiting;
  @override
  Future<String> create(
    String name, {
    GroupAvatar? avatar,
    bool postQuantum = false,
  }) async {
    calls.add(
      '${_metaCall('create', name, avatar)}${postQuantum ? ' pq' : ''}',
    );
    return 'c0';
  }

  @override
  Future<String> setGroupMeta(
    String conv,
    String name, {
    GroupAvatar? avatar,
  }) async {
    final clean = name.trim();
    calls.add(_metaCall('setGroupMeta $conv', clean, avatar));
    convs = [
      for (final c in convs)
        c.id == conv
            ? Conversation(
                id: c.id,
                name: clean,
                avatar: avatar,
                admin: c.admin,
                isAdmin: c.isAdmin,
                hasMailbox: c.hasMailbox,
                mailboxes: c.mailboxes,
                unconfirmedMailboxes: c.unconfirmedMailboxes,
                fullRefusedMailboxes: c.fullRefusedMailboxes,
                members: c.members,
                memberInfo: c.memberInfo,
                closed: c.closed,
                outOfSync: c.outOfSync,
                rejoining: c.rejoining,
                leaving: c.leaving,
                unacked: c.unacked,
                notDelivered: c.notDelivered,
                unread: c.unread,
                last: c.last,
                replacesTag: c.replacesTag,
                ancestorTags: c.ancestorTags,
                pendingMigrations: c.pendingMigrations,
                pendingRehomeMembers: c.pendingRehomeMembers,
                lastPcsAtS: c.lastPcsAtS,
                pcsPending: c.pcsPending,
                postQuantum: c.postQuantum,
              )
            : c,
    ];
    tick();
    return clean;
  }

  @override
  Future<void> setGroupMailboxes(String conv, List<String> mailboxes) async {
    final normalized = [for (final m in mailboxes) m.trim().toLowerCase()];
    calls.add(
      normalized.isEmpty
          ? 'setGroupMailboxes $conv'
          : 'setGroupMailboxes $conv ${normalized.join(',')}',
    );
    onSetGroupMailboxes?.call(conv, normalized);
    convs = [
      for (final c in convs)
        c.id == conv
            ? Conversation(
                id: c.id,
                name: c.name,
                avatar: c.avatar,
                admin: c.admin,
                isAdmin: c.isAdmin,
                hasMailbox: normalized.isNotEmpty,
                mailboxes: normalized,
                unconfirmedMailboxes: [
                  for (final m in normalized)
                    if (!c.mailboxes.contains(m) ||
                        c.unconfirmedMailboxes.contains(m))
                      m,
                ],
                fullRefusedMailboxes: [
                  for (final m in c.fullRefusedMailboxes)
                    if (!normalized.contains(m)) m,
                ],
                members: c.members,
                memberInfo: c.memberInfo,
                closed: c.closed,
                outOfSync: c.outOfSync,
                rejoining: c.rejoining,
                leaving: c.leaving,
                unacked: c.unacked,
                notDelivered: c.notDelivered,
                unread: c.unread,
                last: c.last,
                replacesTag: c.replacesTag,
                ancestorTags: c.ancestorTags,
                pendingMigrations: c.pendingMigrations,
                pendingRehomeMembers: c.pendingRehomeMembers,
                lastPcsAtS: c.lastPcsAtS,
                pcsPending: c.pcsPending,
                postQuantum: c.postQuantum,
              )
            : c,
    ];
    tick();
  }

  @override
  Future<void> refreshGroupMailboxes(String conv) async {
    calls.add('refreshGroupMailboxes $conv');
    onRefreshGroupMailboxes?.call(conv);
    tick();
  }

  void Function(String conv)? onDismissMailboxFullNotices;

  @override
  Future<void> dismissMailboxFullNotices(String conv) async {
    calls.add('dismissMailboxFullNotices $conv');
    onDismissMailboxFullNotices?.call(conv);
    convs = [
      for (final c in convs)
        c.id == conv
            ? Conversation(
                id: c.id,
                name: c.name,
                avatar: c.avatar,
                admin: c.admin,
                isAdmin: c.isAdmin,
                hasMailbox: c.hasMailbox,
                mailboxes: c.mailboxes,
                unconfirmedMailboxes: c.unconfirmedMailboxes,
                fullRefusedMailboxes: const [],
                members: c.members,
                memberInfo: c.memberInfo,
                closed: c.closed,
                outOfSync: c.outOfSync,
                rejoining: c.rejoining,
                leaving: c.leaving,
                unacked: c.unacked,
                notDelivered: c.notDelivered,
                unread: c.unread,
                last: c.last,
                replacesTag: c.replacesTag,
                ancestorTags: c.ancestorTags,
                pendingMigrations: c.pendingMigrations,
                pendingRehomeMembers: c.pendingRehomeMembers,
                lastPcsAtS: c.lastPcsAtS,
                pcsPending: c.pcsPending,
                postQuantum: c.postQuantum,
              )
            : c,
    ];
    tick();
  }

  String _metaCall(String op, String name, GroupAvatar? avatar) {
    final av = switch (avatar) {
      null => '',
      GroupAvatar(emoji: final e?, color: final c) => ' emoji:$c:$e',
      GroupAvatar(icon: final i?, color: final c) => ' icon:$c:$i',
      GroupAvatar(color: final c) => ' color:$c',
    };
    return '$op $name$av'.trimRight();
  }

  @override
  Future<String> offer(String conv) async => 'offer-$conv';
  @override
  Future<String> networkInvite(int ttlS, {String? conv}) async {
    calls.add('networkInvite $ttlS${conv == null ? '' : ' $conv'}');
    if (onNetworkInvite != null) {
      return onNetworkInvite!(ttlS, conv);
    }
    return 'msg1:invite-$ttlS${conv == null ? '' : '-$conv'}';
  }
  @override
  Future<void> accept(String offer) async => calls.add('accept $offer');
  @override
  Future<List<Message>> history(String conv) async => histories[conv] ?? [];
  @override
  Future<void> send(String conv, String text) async {
    calls.add('send $conv $text');
    onSend?.call(conv, text);
    tick();
  }

  @override
  Future<void> sendPhoto(String conv, String sourcePath, String caption) async {
    calls.add('sendPhoto $conv $sourcePath $caption');
    onSendPhoto?.call(conv, sourcePath, caption);
    tick();
  }

  @override
  Future<void> sendVoiceNote(
    String conv,
    String sourcePath,
    String caption,
  ) async {
    calls.add('sendVoiceNote $conv $sourcePath $caption'.trimRight());
    onSendVoiceNote?.call(conv, sourcePath, caption);
    tick();
  }

  @override
  Future<void> sendVideo(
    String conv,
    String videoPath, {
    String? posterPath,
    required int width,
    required int height,
    required int durationMs,
    String caption = '',
  }) async {
    calls.add(
      'sendVideo $conv $videoPath ${width}x$height ${durationMs}ms $caption'
          .trimRight(),
    );
    onSendVideo?.call(
      conv,
      videoPath,
      posterPath,
      width,
      height,
      durationMs,
      caption,
    );
    tick();
  }

  @override
  Future<String> decodeAudioWav(String sourcePath) async {
    calls.add('decodeAudioWav $sourcePath');
    if (onDecodeAudioWav != null) {
      return onDecodeAudioWav!(sourcePath);
    }
    return '$sourcePath.wav';
  }

  @override
  Future<String> downloadAttachment(AttachmentMessage message) async {
    calls.add(
      'downloadAttachment ${message.conv} ${message.sender} ${message.messageId}',
    );
    final path = onDownloadAttachment != null
        ? await onDownloadAttachment!(message)
        : '/tmp/cached-${message.conv}-${message.sender}-${message.messageId}.jpg';
    transferStates[message] = MediaTransfer(
      state: MediaTransferState.done,
      bytesDone: 100,
      bytesTotal: 100,
      localPath: path,
    );
    tick();
    return path;
  }

  @override
  Future<MediaTransfer> attachmentStatus(AttachmentMessage message) async =>
      transferStates[message] ??
      const MediaTransfer(
        state: MediaTransferState.idle,
        bytesDone: 0,
        bytesTotal: 0,
      );

  @override
  Future<void> cancelAttachment(AttachmentMessage message) async {
    calls.add(
      'cancelAttachment ${message.conv} ${message.sender} ${message.messageId}',
    );
    transferStates.remove(message);
    tick();
  }

  @override
  Future<MediaCacheStats> mediaCacheStats() async => mediaCacheStatsValue;

  @override
  Future<void> mediaCacheClear() async {
    calls.add('mediaCacheClear');
    mediaCacheStatsValue = MediaCacheStats(
      bytes: BigInt.zero,
      files: 0,
      maxBytes: mediaCacheStatsValue.maxBytes,
    );
    tick();
  }

  @override
  Future<AutoDownloadPolicy> mediaAutoDownload() async =>
      autoDownloadPolicyValue;

  @override
  Future<void> setMediaAutoDownload(AutoDownloadPolicy policy) async {
    calls.add('setMediaAutoDownload ${policy.name}');
    autoDownloadPolicyValue = policy;
    tick();
  }

  @override
  Future<void> retry(String conv, String msg) async {
    calls.add('retry $conv $msg');
    tick();
  }

  @override
  Future<void> react(String conv, String from, String msg, String emoji) async {
    calls.add('react $conv $from $msg $emoji');
    onReact?.call(conv, from, msg, emoji);
    final list = histories[conv];
    if (list != null) {
      histories[conv] = [
        for (final m in list)
          if (m.originTag == conv && m.from == from && m.id == msg)
            Message(
              from: m.from,
              mine: m.mine,
              id: m.id,
              text: m.text,
              attachment: m.attachment,
              atS: m.atS,
              delivery: m.delivery,
              attempts: m.attempts,
              meta: m.meta,
              originTag: m.originTag,
              systemDivider: m.systemDivider,
              reactions: [
                for (final r in m.reactions)
                  if (!r.mine) r,
                if (emoji.isNotEmpty)
                  Reaction(
                    from: meValue.id,
                    mine: true,
                    emoji: emoji,
                    atS: DateTime.now().millisecondsSinceEpoch ~/ 1000,
                  ),
              ],
            )
          else
            m,
      ];
    }
    tick();
  }

  @override
  Future<void> deleteMessage(String conv, String from, String msg) async {
    calls.add('deleteMessage $conv $from $msg');
    onDeleteMessage?.call(conv, from, msg);
    for (final key in histories.keys.toList()) {
      final list = histories[key]!;
      histories[key] = [
        for (final m in list)
          if (!((key == conv || m.originTag == conv) &&
              m.from == from &&
              m.id == msg))
            m,
      ];
    }
    tick();
  }

  /// Zeroes [conv]'s unread count, with a tick when it moved, as app-core.
  @override
  Future<void> markRead(String conv) async {
    calls.add('markRead $conv');
    if (!convs.any((c) => c.id == conv && c.unread > 0)) return;
    convs = [for (final c in convs) c.id == conv ? withUnread(c, 0) : c];
    tick();
  }

  @override
  Future<void> leave(String conv) async => calls.add('leave $conv');
  @override
  Future<void> deleteConversation(String conv) async {
    calls.add('deleteConversation $conv');
    convs = [
      for (final c in convs)
        if (c.id != conv) c,
    ];
    waiting = [
      for (final j in waiting)
        if (j.id != conv) j,
    ];
    histories.remove(conv);
    tick();
  }

  @override
  Future<void> remove(String conv, String member) async =>
      calls.add('remove $conv $member');
  @override
  Future<void> rejoin(String conv) async => calls.add('rejoin $conv');

  @override
  Future<void> rotateKey(String conv) async {
    calls.add('rotateKey $conv');
    convs = [
      for (final c in convs)
        c.id == conv
            ? Conversation(
                id: c.id,
                name: c.name,
                avatar: c.avatar,
                admin: c.admin,
                isAdmin: c.isAdmin,
                hasMailbox: c.hasMailbox,
                mailboxes: c.mailboxes,
                unconfirmedMailboxes: c.unconfirmedMailboxes,
                fullRefusedMailboxes: c.fullRefusedMailboxes,
                members: c.members,
                memberInfo: c.memberInfo,
                closed: c.closed,
                outOfSync: c.outOfSync,
                rejoining: c.rejoining,
                leaving: c.leaving,
                unacked: c.unacked,
                notDelivered: c.notDelivered,
                unread: c.unread,
                last: c.last,
                replacesTag: c.replacesTag,
                ancestorTags: c.ancestorTags,
                pendingMigrations: c.pendingMigrations,
                pendingRehomeMembers: c.pendingRehomeMembers,
                lastPcsAtS: c.isAdmin ? c.lastPcsAtS + 1 : c.lastPcsAtS,
                pcsPending: !c.isAdmin,
                postQuantum: c.postQuantum,
              )
            : c,
    ];
    tick();
  }

  String Function(String oldTag, List<String>? recipients)?
  onRehomeConversation;

  @override
  Future<String> rehomeConversation(
    String oldTag, {
    List<String>? recipients,
    bool postQuantum = false,
  }) async {
    calls.add(
      'rehomeConversation $oldTag'
      '${recipients == null ? '' : ' ${recipients.join(',')}'}'
      '${postQuantum ? ' pq' : ''}',
    );
    if (onRehomeConversation != null) {
      return onRehomeConversation!(oldTag, recipients);
    }
    final newTag = 'rehomed_$oldTag';
    final old = convs.where((c) => c.id == oldTag).firstOrNull;
    if (old != null) {
      final invited =
          recipients ?? old.members.where((m) => m != meValue.id).toList();
      final replacement = Conversation(
        id: newTag,
        name: old.name,
        avatar: old.avatar,
        admin: meValue.id,
        isAdmin: true,
        hasMailbox: old.hasMailbox,
        mailboxes: old.mailboxes,
        unconfirmedMailboxes: old.mailboxes,
        fullRefusedMailboxes: const [],
        members: [meValue.id],
        memberInfo: const [],
        closed: false,
        outOfSync: false,
        rejoining: false,
        leaving: false,
        unacked: 0,
        notDelivered: 0,
        unread: 0,
        last: old.last,
        replacesTag: oldTag,
        ancestorTags: [oldTag, ...old.ancestorTags],
        pendingMigrations: const [],
        pendingRehomeMembers: invited,
        lastPcsAtS: 0,
        pcsPending: false,
        postQuantum: postQuantum || old.postQuantum,
      );
      convs = [
        for (final c in convs)
          if (c.id != oldTag) c,
        replacement,
      ];
      histories[newTag] = [
        ...(histories[oldTag] ?? const []),
        Message(
          from: meValue.id,
          mine: true,
          id: 'moved:$newTag',
          text: '',
          atS: 1000,
          originTag: newTag,
          systemDivider: 'moved',
          reactions: const [],
        ),
      ];
      tick();
    }
    return newTag;
  }

  @override
  Future<void> acceptMigration(String oldTag, String newTag) async {
    calls.add('acceptMigration $oldTag $newTag');
  }

  @override
  Future<bool> dismissMigration(String oldTag, String newTag) async {
    calls.add('dismissMigration $oldTag $newTag');
    convs = [
      for (final c in convs)
        c.id == oldTag
            ? Conversation(
                id: c.id,
                name: c.name,
                avatar: c.avatar,
                admin: c.admin,
                isAdmin: c.isAdmin,
                hasMailbox: c.hasMailbox,
                mailboxes: c.mailboxes,
                unconfirmedMailboxes: c.unconfirmedMailboxes,
                fullRefusedMailboxes: c.fullRefusedMailboxes,
                members: c.members,
                memberInfo: c.memberInfo,
                closed: c.closed,
                outOfSync: c.outOfSync,
                rejoining: c.rejoining,
                leaving: c.leaving,
                unacked: c.unacked,
                notDelivered: c.notDelivered,
                unread: c.unread,
                last: c.last,
                replacesTag: c.replacesTag,
                ancestorTags: c.ancestorTags,
                pendingMigrations: [
                  for (final m in c.pendingMigrations)
                    if (m.newTag != newTag) m,
                ],
                pendingRehomeMembers: c.pendingRehomeMembers,
                lastPcsAtS: c.lastPcsAtS,
                pcsPending: c.pcsPending,
                postQuantum: c.postQuantum,
              )
            : c,
    ];
    tick();
    return true;
  }

  @override
  Future<int> resendMigrationOffers(String conv) async {
    calls.add('resendMigrationOffers $conv');
    final target = convs.where((c) => c.id == conv).firstOrNull;
    return target?.pendingRehomeMembers.length ?? 0;
  }

  @override
  Future<List<Peer>> peers() async {
    _requireStarted();
    return peerList;
  }

  @override
  Future<Status> status() async {
    _requireStarted();
    return statusValue;
  }
  @override
  Future<List<String>> logTail(int lines) async => [];
  @override
  Future<void> networkChanged() async => calls.add('networkChanged');

  bool quicSuspended = false;

  @override
  Future<void> setQuicSuspended(bool suspended) async {
    _requireStarted();
    calls.add('setQuicSuspended $suspended');
    quicSuspended = suspended;
  }

  String? pushUrl;
  String? pushAuthToken;
  bool pushSyncedValue = false;

  @override
  Future<void> setPushRegistration(String url, String authToken) async {
    _requireStarted();
    calls.add('setPushRegistration $url');
    pushUrl = url;
    pushAuthToken = authToken;
  }

  @override
  Future<void> clearPushRegistration() async {
    _requireStarted();
    calls.add('clearPushRegistration');
    pushUrl = null;
    pushAuthToken = null;
    pushSyncedValue = false;
  }

  @override
  Future<bool> pushSynced() async => pushSyncedValue;

  // The interfaces.
  List<Medium> media = [];
  List<InterfaceConfig> ifaces = [quic0];

  /// When set, `interfaceRemove` is refused with it, as the node refuses.
  String? removeRefusal;

  /// The address app-core gives an interface added without one.
  int derivedAddr = 0x3344;

  /// Each attachment's stream, by interface: the test adds what the node
  /// writes, and closes it to end the attachment.
  final attachments = <(String, StreamController<Uint8List>)>[];

  /// Every attachment's stream, in order.
  List<StreamController<Uint8List>> get attached => [
    for (final (_, c) in attachments) c,
  ];

  /// Interface [name]'s latest attachment.
  StreamController<Uint8List> attachedTo(String name) =>
      attachments.lastWhere((a) => a.$1 == name).$2;

  final pushed = <int>[];
  final pushedTo = <String, List<int>>{};

  /// Runs on each push, before it returns (a throw fails it).
  Future<void> Function(Uint8List)? onPush;

  @override
  Future<List<Medium>> radioMedia() async => media;
  @override
  Future<List<InterfaceConfig>> interfaces() async => [...ifaces];

  @override
  Future<int> suggestAddr(String medium) async => derivedAddr;

  @override
  Future<InterfaceConfig> interfaceAdd(
    String name,
    Transport transport,
    String device,
    String medium,
    int txp,
    int? addr,
  ) async {
    calls.add(
      'interfaceAdd $name ${transport.name}:$device $medium $txp $addr',
    );
    if (media.isEmpty) {
      throw const AppError(
        kind: ErrorKind.notJoined,
        detail: 'join a network that has a radio medium first',
      );
    }
    final m = media.firstWhere((m) => m.name == medium);
    // Saved off while another radio on its medium is on, as app-core does.
    final off = ifaces.any(
      (i) => (i.rnode?.on_ ?? false) && i.rnode!.medium.name == medium,
    );
    final i = rnodeIface(
      name,
      transport,
      device,
      m,
      txp: txp,
      addr: addr ?? derivedAddr,
      on: !off,
    );
    ifaces = [...ifaces, i];
    return i;
  }

  @override
  Future<InterfaceConfig> interfaceSet(String name, InterfaceSettings s) async {
    calls.add(
      'interfaceSet $name ${s.medium} txp ${s.txp} addr ${s.addr} '
      'sf ${s.params.spreadingFactor} duty ${s.params.duty} on ${s.on_}',
    );
    final old = ifaces.firstWhere((i) => i.name == name).rnode!;
    final m = media.firstWhere((m) => m.name == s.medium);
    if (s.on_) oneOnPerMedium(name, s.medium);
    final i = rnodeIface(
      name,
      old.transport,
      old.device,
      m,
      params: s.params,
      txp: s.txp,
      addr: s.addr,
      on: s.on_,
    );
    ifaces = [for (final x in ifaces) x.name == name ? i : x];
    return i;
  }

  /// Refuses [name] on, on [medium], while another radio is on there, in
  /// the node's words (spec/app.md §8: at most one on per medium), the two
  /// named in configuration order, as the node names them.
  void oneOnPerMedium(String name, String medium) {
    final at = ifaces.indexWhere((i) => i.name == name);
    for (final (k, i) in ifaces.indexed) {
      final r = i.rnode;
      if (r != null && i.name != name && r.on_ && r.medium.name == medium) {
        final (a, b) = at >= 0 && at < k ? (name, i.name) : (i.name, name);
        throw AppError(
          kind: ErrorKind.other,
          detail:
              'interfaces $a and $b are both on, on medium $medium: '
              'at most one radio interface is on per medium, so turn one of '
              'them off',
        );
      }
    }
  }

  @override
  Future<void> interfaceRemove(String name) async {
    calls.add('interfaceRemove $name');
    if (removeRefusal case final r?) {
      throw AppError(kind: ErrorKind.other, detail: r);
    }
    ifaces = [
      for (final x in ifaces)
        if (x.name != name) x,
    ];
  }

  @override
  Stream<Uint8List> radioAttach(String name) {
    calls.add('radioAttach $name');
    final c = StreamController<Uint8List>();
    attachments.add((name, c));
    return c.stream;
  }

  @override
  Future<void> radioPush(String name, Uint8List bytes) async {
    await onPush?.call(bytes);
    pushed.addAll(bytes);
    (pushedTo[name] ??= []).addAll(bytes);
  }

  @override
  Future<void> radioDetach(String name) async => calls.add('radioDetach $name');

  @override
  Future<BackupResult> exportBackup(String outPath) async {
    calls.add('exportBackup $outPath');
    return exportBackupResult ??
        BackupResult(
          path: outPath,
          recoveryCode: '12345-67890-12345-67890-12345-67890',
          bytes: BigInt.from(4096),
          hasNetwork: true,
          mediaCount: 0,
          adminGroups: 0,
        );
  }

  @override
  Future<RestoreResult> importBackup(
    String dataDir,
    String backupPath,
    String passphrase,
  ) async {
    calls.add('importBackup $backupPath');
    if (onImportBackup != null) {
      return onImportBackup!(dataDir, backupPath, passphrase);
    }
    return RestoreResult(
      id: meValue.id,
      hasNetwork: true,
      mediaCount: 0,
      memberRejoins: 0,
      adminArchived: 0,
    );
  }

  @override
  Future<List<Profile>> listProfiles(String rootDir) async => [...profileList];

  @override
  Future<Profile> createProfile(String rootDir, String label) async {
    final id = 'p${_nextProfileId++}';
    final active = profileList.isEmpty;
    final p = Profile(
      id: id,
      label: label.trim(),
      dataDir: '$rootDir/profiles/$id',
      active: active,
    );
    profileList = [...profileList, p];
    return p;
  }

  @override
  Future<Profile> setActiveProfile(String rootDir, String id) async {
    profileList = [
      for (final p in profileList)
        Profile(
          id: p.id,
          label: p.label,
          dataDir: p.dataDir,
          active: p.id == id,
          nodeId: p.nodeId,
          deviceName: p.deviceName,
          networkName: p.networkName,
        ),
    ];
    return profileList.firstWhere((p) => p.id == id);
  }

  @override
  Future<Profile> renameProfile(String rootDir, String id, String label) async {
    profileList = [
      for (final p in profileList)
        p.id == id
            ? Profile(
                id: p.id,
                label: label.trim(),
                dataDir: p.dataDir,
                active: p.active,
                nodeId: p.nodeId,
                deviceName: p.deviceName,
                networkName: p.networkName,
              )
            : p,
    ];
    return profileList.firstWhere((p) => p.id == id);
  }

  @override
  Future<void> updateProfileMeta(
    String rootDir,
    String id, {
    String? deviceName,
    String? networkName,
  }) async {
    profileList = [
      for (final p in profileList)
        p.id == id
            ? Profile(
                id: p.id,
                label: p.label,
                dataDir: p.dataDir,
                active: p.active,
                nodeId: p.nodeId,
                deviceName: deviceName == null
                    ? p.deviceName
                    : (deviceName.trim().isEmpty ? null : deviceName.trim()),
                networkName: networkName == null
                    ? p.networkName
                    : (networkName.trim().isEmpty ? null : networkName.trim()),
              )
            : p,
    ];
  }

  @override
  Future<void> discardUnusedProfile(String rootDir, String id) async {
    final profile = profileList.firstWhere((p) => p.id == id);
    if (FileSystemEntity.typeSync(profile.dataDir, followLinks: false) ==
        FileSystemEntityType.notFound) {
      _forgetProfile(id);
    }
  }

  /// Optional hook for tests to inspect/override `readAttachmentBytes`.
  Map<String, Uint8List> attachmentBytes = {};

  /// Optional hook for tests to override `videoStreamUrl`.
  Map<String, String> videoStreamUrls = {};

  /// Optional hook for tests to override `audioStreamUrl`.
  Map<String, String> audioStreamUrls = {};

  /// Simulated vault state for widget tests.
  bool vaultEncrypted = true;
  int vaultPlatform = 3;
  String? vaultPasscode;
  VaultPasscodeKind vaultPasscodeKind = VaultPasscodeKind.none;
  bool vaultHasBiometric = false;
  int vaultTimeoutS = 300;
  bool vaultHideInSwitcher = false;
  int? vaultWipeAfterFailures;
  int vaultFailures = 0;
  int vaultLockoutRemainingS = 0;
  String vaultIdHex = '0123456789abcdef0123456789abcdef';

  @override
  Future<Uint8List> readAttachmentBytes(AttachmentMessage message) async {
    calls.add('readAttachmentBytes ${message.conv} ${message.messageId}');
    final key = '${message.conv}:${message.sender}:${message.messageId}';
    if (attachmentBytes[key] case final bytes?) return bytes;
    // Fallback: read from localPath if present in history.
    final list = histories[message.conv] ?? const [];
    for (final m in list) {
      if (m.from == message.sender && m.id == message.messageId) {
        final path = m.attachment?.localPath;
        if (path != null && File(path).existsSync()) {
          return File(path).readAsBytesSync();
        }
      }
    }
    throw const AppError(kind: ErrorKind.other, detail: 'attachment not cached');
  }

  @override
  Future<String> videoStreamUrl(AttachmentMessage message) async {
    calls.add('videoStreamUrl ${message.conv} ${message.messageId}');
    final key = '${message.conv}:${message.sender}:${message.messageId}';
    if (videoStreamUrls[key] case final url?) return url;
    final list = histories[message.conv] ?? const [];
    for (final m in list) {
      if (m.from == message.sender && m.id == message.messageId) {
        final path = m.attachment?.localPath;
        if (path != null) return path;
      }
    }
    throw const AppError(kind: ErrorKind.other, detail: 'video not cached');
  }

  @override
  Future<String> audioStreamUrl(
    AttachmentMessage message, {
    required bool decodeWav,
  }) async {
    calls.add(
      'audioStreamUrl ${message.conv} ${message.messageId} wav=$decodeWav',
    );
    final key = '${message.conv}:${message.sender}:${message.messageId}';
    if (audioStreamUrls[key] case final url?) return url;
    final ext = decodeWav ? 'wav' : 'ogg';
    return 'http://127.0.0.1:42424/${'a' * 64}/${'b' * 64}.$ext';
  }

  @override
  Future<String> exportAttachmentForShare(AttachmentMessage message) async {
    calls.add('exportAttachmentForShare ${message.conv} ${message.messageId}');
    final list = histories[message.conv] ?? const [];
    for (final m in list) {
      if (m.from == message.sender && m.id == message.messageId) {
        final path = m.attachment?.localPath;
        if (path != null) {
          return path.toLowerCase().endsWith('.enc')
              ? '${path.substring(0, path.length - 4)}.exported'
              : path;
        }
      }
    }
    throw const AppError(kind: ErrorKind.other, detail: 'attachment not cached');
  }

  @override
  Future<RestoreResult> importBackupEncrypted({
    required String dataDir,
    required String backupPath,
    required String passphrase,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) => importBackup(dataDir, backupPath, passphrase);

  VaultLockPolicy get _currentPolicy => VaultLockPolicy(
    timeoutS: vaultTimeoutS,
    hideInSwitcher: vaultHideInSwitcher,
    passcodeKind: vaultPasscode == null
        ? VaultPasscodeKind.none
        : vaultPasscodeKind,
    wipeAfterFailures: vaultWipeAfterFailures,
  );

  VaultActiveInfo get _activeVaultInfo => VaultActiveInfo(
    encrypted: vaultEncrypted,
    vaultIdHex: vaultEncrypted ? vaultIdHex : null,
    policy: _currentPolicy,
    hasPasscode: vaultPasscode != null,
    hasBiometric: vaultHasBiometric,
  );

  final Map<String, Uint8List> fakeFileKeys = {
    'tycus.vault.0123456789abcdef0123456789abcdef.device.0011223344556677':
        Uint8List.fromList(List<int>.filled(32, 0x22)),
  };
  String deviceKeyAlias = 'tycus.vault.0123456789abcdef0123456789abcdef.device.0011223344556677';
  String biometricKeyAlias = 'tycus.vault.0123456789abcdef0123456789abcdef.bio.8899aabbccddeeff';

  @override
  Future<VaultInspect> vaultInspect(String dataDir) async {
    final hasConf = File('$dataDir/node.conf').existsSync();
    if (vaultPasscode != null) {
      return VaultInspect(
        state: VaultState.needsPasscodeUnlock,
        vaultIdHex: vaultIdHex,
        policy: _currentPolicy,
        hasBiometric: vaultHasBiometric,
        biometricSlot: vaultHasBiometric
            ? VaultOsSlot(
                keyAlias: biometricKeyAlias,
                osBlob: Uint8List(0),
              )
            : null,
        consecutiveFailures: vaultFailures,
        remainingLockoutS: BigInt.from(vaultLockoutRemainingS),
      );
    }
    if (hasConf || startedDir == dataDir) {
      return VaultInspect(
        state: VaultState.needsDeviceUnlock,
        vaultIdHex: vaultIdHex,
        policy: _currentPolicy,
        hasBiometric: false,
        deviceSlot: VaultOsSlot(
          keyAlias: deviceKeyAlias,
          osBlob: Uint8List(0),
        ),
        consecutiveFailures: 0,
        remainingLockoutS: BigInt.zero,
      );
    }
    return VaultInspect(
      state: VaultState.uninit,
      hasBiometric: false,
      consecutiveFailures: 0,
      remainingLockoutS: BigInt.zero,
    );
  }

  /// Thrown by `vaultSweepLocked`.
  Object? sweepLockedError;

  @override
  Future<void> vaultSweepLocked(String dataDir) async {
    calls.add('vaultSweepLocked $dataDir');
    if (sweepLockedError case final e?) throw e;
    if (started) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'cannot run locked media sweep while a node is running',
      );
    }
  }

  final List<String> fileKeyCalls = [];

  @override
  Future<Uint8List> vaultFileKeyCreate(String rootDir, String keyAlias) async {
    fileKeyCalls.add('vaultFileKeyCreate $keyAlias');
    if (fakeFileKeys.containsKey(keyAlias)) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'file key already exists',
      );
    }
    final key = Uint8List.fromList(List<int>.generate(32, (i) => (i + 7) & 0xff));
    fakeFileKeys[keyAlias] = Uint8List.fromList(key);
    return key;
  }

  @override
  Future<Uint8List> vaultFileKeyOpen(String rootDir, String keyAlias) async {
    fileKeyCalls.add('vaultFileKeyOpen $keyAlias');
    final existing = fakeFileKeys[keyAlias];
    if (existing == null) {
      throw const AppError(kind: ErrorKind.other, detail: 'file key not found');
    }
    return Uint8List.fromList(existing);
  }

  @override
  Future<void> vaultFileKeyDelete(String rootDir, String keyAlias) async {
    fileKeyCalls.add('vaultFileKeyDelete $keyAlias');
    fakeFileKeys.remove(keyAlias);
  }

  @override
  Future<VaultUnlocked> vaultInitOrMigrateDevice({
    required String dataDir,
    required String name,
    required String vaultIdHex,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) async {
    this.vaultIdHex = vaultIdHex;
    deviceKeyAlias = keyAlias;
    final me = await start(dataDir, name);
    return VaultUnlocked(me: me, info: _activeVaultInfo);
  }

  @override
  Future<VaultUnlocked> vaultUnlockWithOsKey({
    required String dataDir,
    required String name,
    required bool isBiometric,
    required Uint8List kek,
  }) async {
    if (isBiometric) {
      vaultFailures = 0;
      vaultLockoutRemainingS = 0;
    }
    final me = await start(dataDir, name);
    return VaultUnlocked(me: me, info: _activeVaultInfo);
  }

  @override
  Future<VaultPasscodeUnlockResult> vaultUnlockWithPasscode({
    required String rootDir,
    required String dataDir,
    required String name,
    required String passcode,
  }) async {
    calls.add('vaultUnlockWithPasscode');
    if (vaultLockoutRemainingS > 0) {
      return VaultPasscodeUnlockResult(
        outcome: PasscodeUnlockOutcome.lockedOut,
        consecutiveFailures: vaultFailures,
        lockoutRemainingS: BigInt.from(vaultLockoutRemainingS),
        attemptsUntilWipe: vaultWipeAfterFailures == null
            ? null
            : (vaultWipeAfterFailures! - vaultFailures).clamp(0, 100),
        deleteOsKeyAliases: const [],
      );
    }
    if (passcode == vaultPasscode) {
      vaultFailures = 0;
      vaultLockoutRemainingS = 0;
      final me = await start(dataDir, name);
      return VaultPasscodeUnlockResult(
        outcome: PasscodeUnlockOutcome.unlocked,
        me: me,
        info: _activeVaultInfo,
        consecutiveFailures: 0,
        lockoutRemainingS: BigInt.zero,
        deleteOsKeyAliases: const [],
      );
    }
    vaultFailures += 1;
    if (vaultWipeAfterFailures != null &&
        vaultFailures >= vaultWipeAfterFailures!) {
      vaultPasscode = null;
      vaultPasscodeKind = VaultPasscodeKind.none;
      vaultHasBiometric = false;
      vaultFailures = 0;
      return VaultPasscodeUnlockResult(
        outcome: PasscodeUnlockOutcome.wiped,
        consecutiveFailures: vaultWipeAfterFailures!,
        lockoutRemainingS: BigInt.zero,
        attemptsUntilWipe: 0,
        deleteOsKeyAliases: [biometricKeyAlias],
      );
    }
    final delay = switch (vaultFailures) {
      <= 5 => 0,
      6 => 30,
      7 => 60,
      8 => 300,
      _ => 900,
    };
    vaultLockoutRemainingS = delay;
    return VaultPasscodeUnlockResult(
      outcome: PasscodeUnlockOutcome.wrongPasscode,
      consecutiveFailures: vaultFailures,
      lockoutRemainingS: BigInt.from(delay),
      attemptsUntilWipe: vaultWipeAfterFailures == null
          ? null
          : (vaultWipeAfterFailures! - vaultFailures).clamp(0, 100),
      deleteOsKeyAliases: const [],
    );
  }

  @override
  Future<VaultActiveInfo> vaultActiveInfo() async => _activeVaultInfo;

  @override
  Future<bool> vaultVerifyCurrentPasscode(String passcode) async =>
      vaultPasscode != null && passcode == vaultPasscode;

  @override
  Future<VaultSlotChangeResult> vaultEnablePasscode({
    required String passcode,
    required VaultPasscodeKind kind,
    required int timeoutS,
    required bool hideInSwitcher,
    int? wipeAfterFailures,
  }) async {
    calls.add('vaultEnablePasscode ${kind.name} $timeoutS');
    if (passcode.length < 6) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'Passcode must be at least 6 characters.',
      );
    }
    vaultPasscode = passcode;
    vaultPasscodeKind = kind;
    vaultTimeoutS = timeoutS;
    vaultHideInSwitcher = hideInSwitcher;
    vaultWipeAfterFailures = wipeAfterFailures;
    vaultFailures = 0;
    tick();
    return VaultSlotChangeResult(
      info: _activeVaultInfo,
      deleteOsKeyAlias: deviceKeyAlias,
    );
  }

  @override
  Future<VaultActiveInfo> vaultChangePasscode({
    required String currentPasscode,
    required String newPasscode,
    required VaultPasscodeKind newKind,
  }) async {
    calls.add('vaultChangePasscode ${newKind.name}');
    if (currentPasscode != vaultPasscode) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'Current passcode is incorrect.',
      );
    }
    if (newPasscode.length < 6) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'Passcode must be at least 6 characters.',
      );
    }
    vaultPasscode = newPasscode;
    vaultPasscodeKind = newKind;
    tick();
    return _activeVaultInfo;
  }

  @override
  Future<VaultSlotChangeResult> vaultCommitDisablePasscode({
    required String currentPasscode,
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) async {
    calls.add('vaultDisablePasscode');
    if (currentPasscode != vaultPasscode) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'Current passcode is incorrect.',
      );
    }
    final oldBio = vaultHasBiometric ? biometricKeyAlias : null;
    deviceKeyAlias = keyAlias;
    vaultPasscode = null;
    vaultPasscodeKind = VaultPasscodeKind.none;
    vaultHasBiometric = false;
    vaultWipeAfterFailures = null;
    vaultFailures = 0;
    tick();
    return VaultSlotChangeResult(
      info: _activeVaultInfo,
      deleteOsKeyAlias: oldBio,
    );
  }

  @override
  Future<VaultSlotChangeResult> vaultCommitBiometricSlot({
    required String keyAlias,
    required Uint8List osBlob,
    required Uint8List kek,
  }) async {
    calls.add('vaultCommitBiometricSlot');
    final oldBio = vaultHasBiometric ? biometricKeyAlias : null;
    biometricKeyAlias = keyAlias;
    vaultHasBiometric = true;
    tick();
    return VaultSlotChangeResult(
      info: _activeVaultInfo,
      deleteOsKeyAlias: oldBio,
    );
  }

  @override
  Future<VaultSlotChangeResult> vaultDisableBiometric() async {
    calls.add('vaultDisableBiometric');
    final oldBio = biometricKeyAlias;
    vaultHasBiometric = false;
    tick();
    return VaultSlotChangeResult(
      info: _activeVaultInfo,
      deleteOsKeyAlias: oldBio,
    );
  }

  @override
  Future<VaultActiveInfo> vaultUpdatePolicy({
    required int timeoutS,
    required bool hideInSwitcher,
    int? wipeAfterFailures,
  }) async {
    calls.add('vaultUpdatePolicy $timeoutS $hideInSwitcher $wipeAfterFailures');
    vaultTimeoutS = timeoutS;
    vaultHideInSwitcher = hideInSwitcher;
    vaultWipeAfterFailures = wipeAfterFailures;
    tick();
    return _activeVaultInfo;
  }

  @override
  Future<List<String>> vaultProfileOsAliases(
    String rootDir,
    String dataDir,
  ) async => [];

  @override
  Future<List<String>> vaultWipeDir(String rootDir, String dataDir) async {
    calls.add('vaultWipeDir $dataDir');
    vaultPasscode = null;
    vaultPasscodeKind = VaultPasscodeKind.none;
    vaultHasBiometric = false;
    return [];
  }

  @override
  Future<Profile?> deleteProfile(String rootDir, String id) async {
    final removed = profileList.firstWhere((p) => p.id == id);
    if (started && startedDir == removed.dataDir) {
      throw const AppError(
        kind: ErrorKind.other,
        detail: 'cannot remove profile while its node is running',
      );
    }
    onDeleteProfile?.call(removed.dataDir);
    return _forgetProfile(id);
  }

  Profile? _forgetProfile(String id) {
    final remaining = [
      for (final p in profileList)
        if (p.id != id) p,
    ];
    if (remaining.isEmpty) {
      profileList = [];
      return null;
    }
    final hasActive = remaining.any((p) => p.active);
    profileList = [
      for (var i = 0; i < remaining.length; i++)
        Profile(
          id: remaining[i].id,
          label: remaining[i].label,
          dataDir: remaining[i].dataDir,
          active: hasActive ? remaining[i].active : i == 0,
          nodeId: remaining[i].nodeId,
          deviceName: remaining[i].deviceName,
          networkName: remaining[i].networkName,
        ),
    ];
    return profileList.firstWhere((p) => p.active);
  }
}

const quic0 = InterfaceConfig(
  name: 'quic0',
  quic: QuicConfig(listen: '[::]:0', cost: 10),
);

RadioParams paramsOf(Medium m) => RadioParams(
  frequencyHz: m.frequencyHz,
  bandwidthHz: m.bandwidthHz,
  spreadingFactor: m.spreadingFactor,
  codingRate: m.codingRate,
  duty: m.duty,
);

/// A saved RNode interface, as app-core gives it.
InterfaceConfig rnodeIface(
  String name,
  Transport transport,
  String device,
  Medium m, {
  RadioParams? params,
  int txp = 14,
  int addr = 0x3344,
  bool on = true,
}) {
  final p = params ?? paramsOf(m);
  return InterfaceConfig(
    name: name,
    rnode: RnodeConfig(
      transport: transport,
      device: device,
      on_: on,
      medium: m,
      params: p,
      overridden: p != paramsOf(m),
      txp: txp,
      addr: addr,
    ),
  );
}

/// A radio interface's state in the status.
InterfaceStatus radioStatus(
  String name, {
  bool on = true,
  bool running = false,
  int? boot,
  List<String> neighbors = const [],
  List<Collision> collisions = const [],
  String? lastError,
}) => InterfaceStatus(
  name: name,
  radio: RadioState(
    on_: on,
    running: running,
    boot: boot,
    neighbors: neighbors,
    collisions: collisions,
    lastError: lastError,
  ),
);

/// A status with [interfaces], and optional [canInvite]/[issuer] fields.
Status statusWith(
  List<InterfaceStatus> interfaces, {
  String? issuer,
  String? issuerRoute,
  bool canInvite = false,
  List<String> linksUp = const [],
}) => Status(
  issuer: issuer,
  issuerRoute: issuerRoute,
  canInvite: canInvite,
  linksUp: linksUp,
  held: const [],
  dropped: const [],
  interfaces: interfaces,
);

const medium915 = Medium(
  name: 'lora915',
  frequencyHz: 915000000,
  bandwidthHz: 125000,
  spreadingFactor: 9,
  codingRate: 5,
  duty: 1.0,
);

Conversation conv(
  String id,
  String name, {
  GroupAvatar? avatar,
  List<String> members = const ['aa11bb22cc33dd44'],
  List<MemberInfo> memberInfo = const [],
  bool isAdmin = true,
  bool hasMailbox = true,
  List<String>? mailboxes,
  List<String> unconfirmedMailboxes = const [],
  List<String> fullRefusedMailboxes = const [],
  bool closed = false,
  int unacked = 0,
  int notDelivered = 0,
  int unread = 0,
  bool outOfSync = false,
  bool rejoining = false,
  bool leaving = false,
  LastMessage? last,
  String? replacesTag,
  List<String>? ancestorTags,
  List<PendingMigration> pendingMigrations = const [],
  List<String> pendingRehomeMembers = const [],
  int lastPcsAtS = 0,
  bool pcsPending = false,
  bool postQuantum = false,
}) {
  final effectiveMailboxes =
      mailboxes ??
      (hasMailbox ? const ['11111111111111111111111111111111'] : const []);
  return Conversation(
    id: id,
    name: name,
    avatar: avatar,
    admin: members.first,
    isAdmin: isAdmin,
    hasMailbox: mailboxes != null ? mailboxes.isNotEmpty : hasMailbox,
    mailboxes: effectiveMailboxes,
    unconfirmedMailboxes: unconfirmedMailboxes,
    fullRefusedMailboxes: fullRefusedMailboxes,
    members: members,
    memberInfo: memberInfo,
    closed: closed,
    outOfSync: outOfSync,
    rejoining: rejoining,
    leaving: leaving,
    unacked: unacked,
    notDelivered: notDelivered,
    unread: unread,
    last: last,
    replacesTag: replacesTag,
    ancestorTags: ancestorTags ?? [?replacesTag],
    pendingMigrations: pendingMigrations,
    pendingRehomeMembers: pendingRehomeMembers,
    lastPcsAtS: lastPcsAtS,
    pcsPending: pcsPending,
    postQuantum: postQuantum,
  );
}

/// [c] with unread count [n].
Conversation withUnread(Conversation c, int n) => Conversation(
  id: c.id,
  name: c.name,
  avatar: c.avatar,
  admin: c.admin,
  isAdmin: c.isAdmin,
  hasMailbox: c.hasMailbox,
  mailboxes: c.mailboxes,
  unconfirmedMailboxes: c.unconfirmedMailboxes,
  fullRefusedMailboxes: c.fullRefusedMailboxes,
  members: c.members,
  memberInfo: c.memberInfo,
  closed: c.closed,
  outOfSync: c.outOfSync,
  rejoining: c.rejoining,
  leaving: c.leaving,
  unacked: c.unacked,
  notDelivered: c.notDelivered,
  unread: n,
  last: c.last,
  replacesTag: c.replacesTag,
  ancestorTags: c.ancestorTags,
  pendingMigrations: c.pendingMigrations,
  pendingRehomeMembers: c.pendingRehomeMembers,
  lastPcsAtS: c.lastPcsAtS,
  pcsPending: c.pcsPending,
  postQuantum: c.postQuantum,
);
