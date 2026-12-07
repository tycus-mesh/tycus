PRAGMA foreign_keys=OFF;
BEGIN TRANSACTION;
CREATE TABLE kv (
    k TEXT PRIMARY KEY,
    v BLOB NOT NULL
);
INSERT INTO kv VALUES('schema',X'3330');
CREATE TABLE enrollment (
        k TEXT PRIMARY KEY,
        v BLOB NOT NULL
    );
INSERT INTO enrollment VALUES('schema',X'38');
INSERT INTO enrollment VALUES('origination',X'b94af3eb8878fb2ec4b42abec26da6e50000b419b8190683656dd40a6d49d528');
INSERT INTO enrollment VALUES('chain',X'0194e1ad8e5a00b05d1eda207c9352285303225805ddf624d8c1e71e7aeb5c908800b94af3eb8878fb2ec4b42abec26da6e50000b419b8190683656dd40a6d49d52800000004fd5f864208c08d61c5901d083432ea424f9578f0c7bd84780c491fb225b232b73977cd909fe22e07cd59e95deb87233fb9f18efedbcddac0097748816c83a90e');
CREATE TABLE peers (
        iface TEXT NOT NULL,
        node_id BLOB NOT NULL,
        name TEXT NOT NULL,
        addr TEXT,
        dial INTEGER NOT NULL,
        inviter INTEGER NOT NULL,
        PRIMARY KEY (iface, node_id)
    );
INSERT INTO peers VALUES('quic0',X'21c548abe1efde8353f6403abb071a50','alice','127.0.0.1:23940',1,1);
CREATE TABLE invites (
        secret BLOB PRIMARY KEY,
        flags INTEGER NOT NULL,
        serial INTEGER NOT NULL UNIQUE,
        expires INTEGER NOT NULL,
        used_by BLOB,
        used_at INTEGER,
        sponsor BLOB
    );
CREATE TABLE net_revoked (
        subject BLOB PRIMARY KEY,
        rec BLOB NOT NULL
    ) WITHOUT ROWID;
INSERT INTO net_revoked VALUES(X'69c4d08fcbf349840923ed94f230bab0',X'0169c4d08fcbf349840923ed94f230bab0e567f5151ac27e5c8afa1f91d782feb5c0aa2b45b9d5f8a88a6b828cbb52904af8361f949c48b2d2a9f47b5fcbfe5c10677f64e866b471969309c4126b4fd306');
CREATE TABLE media (
        name TEXT PRIMARY KEY,
        key BLOB NOT NULL,
        radio BLOB NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE membership (
        k TEXT PRIMARY KEY,
        v BLOB NOT NULL
    );
INSERT INTO membership VALUES('schema',X'36');
CREATE TABLE subs (
        tag BLOB PRIMARY KEY,
        roots BLOB NOT NULL,
        cap BLOB
    ) WITHOUT ROWID;
CREATE TABLE publish (
        tag BLOB PRIMARY KEY,
        cap BLOB NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE revoked (
        tag BLOB NOT NULL,
        subject BLOB NOT NULL,
        right INTEGER NOT NULL,
        rev BLOB NOT NULL,
        PRIMARY KEY (tag, subject, right)
    ) WITHOUT ROWID;
CREATE TABLE sub_apps (
        tag BLOB PRIMARY KEY REFERENCES subs (tag) ON DELETE CASCADE,
        app TEXT NOT NULL,
        mailboxes BLOB NOT NULL,
        cursor BLOB,
        pulled_from BLOB
    ) WITHOUT ROWID;
CREATE TABLE app_requests (
        app TEXT NOT NULL,
        idem BLOB NOT NULL,
        msg_id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        PRIMARY KEY (app, idem)
    ) WITHOUT ROWID;
INSERT INTO app_requests VALUES('chat',X'1de2bd663587c9baaaf1494f4bc34afe',X'1a5a0d7d6377a2e0',1796222147);
CREATE TABLE mailbox_groups (
        tag BLOB PRIMARY KEY REFERENCES subs (tag) ON DELETE CASCADE,
        bytes INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID;
CREATE TABLE mailbox_log (
        seq INTEGER PRIMARY KEY,
        tag BLOB NOT NULL REFERENCES mailbox_groups (tag) ON DELETE CASCADE,
        src BLOB NOT NULL,
        msg_id BLOB NOT NULL,
        is_commit INTEGER NOT NULL,
        at INTEGER NOT NULL,
        payload BLOB NOT NULL,
        UNIQUE (tag, src, msg_id)
    );
CREATE TABLE outbox (
                id INTEGER PRIMARY KEY,
                peer BLOB NOT NULL,
                key_src BLOB NOT NULL,
                key_id BLOB NOT NULL,
                bytes BLOB NOT NULL,
                kind INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 4),
                subject BLOB,
                rights INTEGER,
                version INTEGER,
                sync INTEGER,
                stream INTEGER NOT NULL CHECK (stream BETWEEN 0 AND 2),
                stream_id BLOB,
                expires INTEGER NOT NULL,
                attempts INTEGER NOT NULL,
                next_try INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'rejected'))
            );
INSERT INTO outbox VALUES(1,X'21c548abe1efde8353f6403abb071a50',X'142275fde742b8e583ab0fa4df868074',X'1a5a0d7d6377a2e0',X'',0,NULL,NULL,NULL,NULL,2,X'21c548abe1efde8353f6403abb071a50',1796222147065011,0,1796221547065011,'accepted');
CREATE TABLE inbox (
                app TEXT NOT NULL,
                src BLOB NOT NULL,
                msg_id BLOB NOT NULL,
                grp BLOB,
                at INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                acked INTEGER NOT NULL DEFAULT 0,
                meta BLOB,
                payload BLOB NOT NULL,
                PRIMARY KEY (src, msg_id)
            );
INSERT INTO inbox VALUES('chat',X'21c548abe1efde8353f6403abb071a50',X'd0042cffeece1ce1',NULL,1796221547108521,1796222147,0,X'0101000000000121c548abe1efde8353f6403abb071a500000',X'02fb527aa1bd36cf1e147f1f357e6243fb0121c548abe1efde8353f6403abb071a5001a3dcec97aa1ac2e2cec677f1ff2df3b101142275fde742b8e583ab0fa4df868074b94af3eb8878fb2ec4b42abec26da6e50000b419b8190683656dd40a6d49d528fd77d3a101000000015c5004d2010b6e3e9f3f76c3dd2b1ba419737e356aeec45a63535ac5d1b5c02dac4d9fd46a7c3e0cceb3e86105acaecfe9652e7376c61dff704572f945ebf20d01142275fde742b8e583ab0fa4df868074b94af3eb8878fb2ec4b42abec26da6e50000b419b8190683656dd40a6d49d528fd77d3a10200000001da444ce3592b943b9b0cb0e369a9a67ddcc14b6185b83f2823863435dd21a8c08af261839b42590e6c3ed275abf1508df2d6fef73a95f1a5250ffbe70a897606000100030001407620535f2585f8bc1164af90b86d5c05e91fbbf70c0d74187c1c19ad5e2b9582954720172e58d02d0fa6fa5ae0277515a70b8603fe212c037aafef274a405f8c611b3b33ee17c2981f876cc844836bbd3317ad87bd9729401ea036164ecb03f351910837bd651bfbd2282e617d62d8ab61d5b95465022f4338d16c12965f6392e1db7cb2270b7d2f2caa2ab35b3bfc0de8a5efab059edc8c26a88d38571c8171119ab3f2f019efc5f585690f888fded36c8a7c9454515c85fe55da795b1ab49930e5ee06eaea7f0a0661da59e085604be8665b6e1c7c5eedfaa908aac6be6d9f1c772db08b2838d794d74f9a2a444fca0649a11b2e5ad66772ac6a7da2fc174bd7452451ba6ee06a661c91e2128d5c9296fb8de3dba0d9d8363f440231e551862ffed525c36d62724c7ace2d42defbb588495ded86bc1e07d2ed1233b57208086369a7ab9cc127188316a9d5f5413d7ea0aaecc4ad264368421dda0c80bb374f8f177fb53cd7189e5624bb125c9fb202360db4f5fbcd6710814eca2e868d34e99daae90334a2f64f41583cd46d560ec5e1f23137ae9db477b8da9862f160115a1628ef390e799b5b5d6a9f5f12a385d64544bb38220cbae381e1f73e7fc2f876e3c1bc4f6aa235916c7c400aa3e2a6d3f89c17799b0cfac81ed5ebc6b0b5d6cabc05750d741ef8ea8ad4e8f06b27b00bec56554e9ce7134c9ee0ac91e2a2fef4477f0f7ff14dea8fe2acacde5eada03adb7ddc1b2dcb6c03c6c332f1dfc8b23e19baec2e0ab9e3c6c6ad8a6950dbbe13e5be4d5fdcce606d11a061fdb9dff2c9adba940d097cbaf5fbd7adca0a9a8a0eb79112daef3197c8387098c5ec8e29963b513ad69fe2318b472f134304882336ce8e2bb99feb6b28a304e0f1aaa2b0d1f61e8dda7de779b10b4a1584deb693c3f9b1e49492e5ec4ccd0145c4f543e64ab04a59fb5c7023fc4110a0b0809672845e5d1d30e83f76338964cbc0101c2b371da93d6cdac7af12aed3081d556bbdf8eceefb048495fe85c58ad926b0b89017fea14ea93f957289e46344825e62b41f1863409b31b0c4cdc81600df34bc267d94ae91bc8ab2cc9090678cf6fb049d5c638de933c9d35b6efa62460f8cac951d195ccee2cf4e5abc01b59bfcd331a4995ae29d129620d280731bd8e848269a791df13989c900dd7a08bc2a24a42f96ed67fadf42b4cc0b89ddb0d52273d318a222f31c704d0841be58d230ec6f724dca7cd0711d8794cb76f86d9805163ee3a84dc910fbc92ae9ee50c625b5ce9434661de3edeb21ee788549513e2ea40c3eff453f684a05fc448c3d6bd3257332609ea5');
CREATE TABLE node_meta (
        one INTEGER PRIMARY KEY CHECK (one = 0),
        node_id BLOB NOT NULL,
        next_msg INTEGER NOT NULL,
        next_sweep INTEGER NOT NULL,
        clock_s INTEGER NOT NULL
    );
INSERT INTO node_meta VALUES(0,X'142275fde742b8e583ab0fa4df868074',3,1796221605796594,1796221540);
CREATE TABLE timers (
        at INTEGER NOT NULL,
        timer BLOB NOT NULL,
        n INTEGER NOT NULL CHECK (n > 0),
        PRIMARY KEY (at, timer)
    ) WITHOUT ROWID;
INSERT INTO timers VALUES(1796229834596568,X'8202a0',1);
CREATE TABLE seen (
        src BLOB NOT NULL,
        id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        digest BLOB NOT NULL,
        PRIMARY KEY (src, id)
    ) WITHOUT ROWID;
INSERT INTO seen VALUES(X'142275fde742b8e583ab0fa4df868074',X'1a5a0d7d6377a2e0',1796222147065011,X'e6e183f7d788387e');
INSERT INTO seen VALUES(X'21c548abe1efde8353f6403abb071a50',X'0af7519ef37a96b3',1796243146963356,X'36a33421ad455cac');
INSERT INTO seen VALUES(X'21c548abe1efde8353f6403abb071a50',X'd0042cffeece1ce1',1796222147100295,X'e371158e007f34bf');
CREATE TABLE retained (
        src BLOB NOT NULL,
        id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        fwd BLOB,
        r_seq INTEGER,
        r_tag BLOB,
        r_at INTEGER,
        r_from BLOB,
        r_len INTEGER,
        PRIMARY KEY (src, id)
    ) WITHOUT ROWID;
CREATE TABLE catch_up (
        peer BLOB NOT NULL PRIMARY KEY,
        since INTEGER NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE trees (
        tag BLOB PRIMARY KEY,
        roots BLOB NOT NULL,
        local INTEGER NOT NULL CHECK (local IN (0, 1)),
        joined_at INTEGER,
        up BLOB
    ) WITHOUT ROWID;
CREATE TABLE tree_branches (
        tag BLOB NOT NULL,
        peer BLOB NOT NULL,
        expires INTEGER NOT NULL,
        cap BLOB NOT NULL,
        member INTEGER NOT NULL CHECK (member IN (0, 1)),
        PRIMARY KEY (tag, peer),
        FOREIGN KEY (tag) REFERENCES trees (tag) DEFERRABLE INITIALLY DEFERRED
    ) WITHOUT ROWID;
CREATE TABLE verified (
        ref BLOB PRIMARY KEY,
        cap BLOB NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE cap_sent (
        peer BLOB NOT NULL,
        ref BLOB NOT NULL,
        PRIMARY KEY (peer, ref)
    ) WITHOUT ROWID;
CREATE TRIGGER mailbox_log_in AFTER INSERT ON mailbox_log BEGIN
        UPDATE mailbox_groups SET bytes = bytes + length(NEW.payload) WHERE tag = NEW.tag;
    END;
CREATE TRIGGER mailbox_log_out AFTER DELETE ON mailbox_log BEGIN
        UPDATE mailbox_groups SET bytes = bytes - length(OLD.payload) WHERE tag = OLD.tag;
    END;
CREATE INDEX mailbox_log_tag ON mailbox_log (tag);
CREATE INDEX mailbox_log_evict ON mailbox_log (tag, is_commit);
CREATE INDEX mailbox_log_at ON mailbox_log (at);
COMMIT;
