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
INSERT INTO enrollment VALUES('origination',X'60e4a489e5af7970b10a8b29d14d6dab126f6d8f101d1d036f5427a47d933e58');
INSERT INTO enrollment VALUES('chain',X'0160b93249a2172bb788f78e6ce1a3370b37d9211357c6c1b5f23777d02215c7260060e4a489e5af7970b10a8b29d14d6dab126f6d8f101d1d036f5427a47d933e5800000004d88c3faa96af5d968d0866f1dfc3622e4755f4797b819c95598fcbe96530402131ad04feeb44bee60b9f1a07f25b097280482a98ffd93ee9e4fa0fe22e311000');
CREATE TABLE peers (
        iface TEXT NOT NULL,
        node_id BLOB NOT NULL,
        name TEXT NOT NULL,
        addr TEXT,
        dial INTEGER NOT NULL,
        inviter INTEGER NOT NULL,
        PRIMARY KEY (iface, node_id)
    );
INSERT INTO peers VALUES('quic0',X'c0c4cea72a9d84625fa9c44469d6a8f2','alice','127.0.0.1:25135',1,1);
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
INSERT INTO net_revoked VALUES(X'a7f039b4b1752129b26c88fda271e5ae',X'01a7f039b4b1752129b26c88fda271e5ae6eb0ce0bc2f561f9bada1076e06eecee549fbd0a05072e382b3d83088e8aa11a459dbacc715ba38463dc6406345ef2823eca2201d8a87012b86c738fde4f1707');
CREATE TABLE media (
        name TEXT PRIMARY KEY,
        key BLOB NOT NULL,
        radio BLOB NOT NULL
    ) WITHOUT ROWID;
CREATE TABLE membership (
        k TEXT PRIMARY KEY,
        v BLOB NOT NULL
    );
INSERT INTO membership VALUES('schema',X'37');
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
INSERT INTO app_requests VALUES('chat',X'a349afc8fded47d8719c2be89de9c756',X'5c09dc591bf94e94',1796361732);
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
INSERT INTO outbox VALUES(1,X'c0c4cea72a9d84625fa9c44469d6a8f2',X'f5d8d41ef6611ba54dc39108e7b571b9',X'5c09dc591bf94e94',X'',0,NULL,NULL,NULL,NULL,2,X'c0c4cea72a9d84625fa9c44469d6a8f2',1796361732333639,0,1796361132333639,'accepted');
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
INSERT INTO inbox VALUES('chat',X'c0c4cea72a9d84625fa9c44469d6a8f2',X'0bb61c35a1466ab3',NULL,1796361132374404,1796361732,0,X'01010000000003c0c4cea72a9d84625fa9c44469d6a8f20000',X'022f9b254f5c82d32cede07c6a42717a0301c0c4cea72a9d84625fa9c44469d6a8f201f0a0c2c1169c4787c658c063d77a6dd901f5d8d41ef6611ba54dc39108e7b571b960e4a489e5af7970b10a8b29d14d6dab126f6d8f101d1d036f5427a47d933e5896a1cde20100000001406a28329392a1d4e61620590e2f266cbc4045b8585ede179b901c9a86fe4e70785b5c863535723f0d8a48334b22ccbd45750a8f61f55caaf8405facab7fc50401f5d8d41ef6611ba54dc39108e7b571b960e4a489e5af7970b10a8b29d14d6dab126f6d8f101d1d036f5427a47d933e5896a1cde2020000000165f60aca76880c7419606e5575990c1452a8bb17c7e1062cb79c8670bf25b4fe2ce78bc811542368b3b837981137fe4fea8babf1bea24d2a43c5f5b6f15f910b0001000300014076202b8321b722490b3e44ff30fe33fdd6394dd627a60bd224f57cfd6083ccce22bd20f65545540060fefca42b70c25c7fbef0a2693903d8510d1bbae5aeb39752064833a32bdd11499892bcd299326d2be96208d69b8ec4f4686547d81f75e37293174cfb5e6d86a632059b89274ddfe288b983741a3d433864019c0cde3fb595c7ffc7972686451304806034baf133374986c167b7b05223e93d0d54d9e9f8be2bb08a49df3afd065f626715dee43b9e03f979f5c9fa023264e964657d9d98b500be301fca03a835d2e40b4fcde636b156f8af9772b10be9acac0b6b43a60d0e51439669a4bf203948cc08c1d13be58ab6839211a04615e165e223f48b6aa74e33c8313de7b5a9d182b4c3aa53d521065fc23d32989aff74b874bd807cd14bebf2ec8d31c52aa2c864b36ad790d5f49c93dbfc6fe12cd3b2e0e0ea69f61d760046cbe2c17cb21921cee6400056656b80cff9116996c52e06307f924d47a7e46e8fbca76e1127953bc242f095e8c9ff28037f6306cdb697d0a7620ce3857ab5339829b08185df08e22dc255196476fb2b5aaa857c812ac1f1ffce59c846cc52815f676f0cc8f344422765bb6ac38468cb2d0da5a84bf5a0d723dda0a7a2d2acb80b2d2c2d359f578000707f3b7c4900a0cf398c0897afc7b832843f836f4826561f2acd0aaac51ed0e350b42811473ec2170d787ebd16527480df865882cee6ca7199ddbf2181384841fca58055c5ae902675f0d67dbce81b8098e6af02ea5c439f435f83a5eca4bbb7c343af35a12ae47d35661e59fa3356b663512802621bca993d11ba370f25cda7c1266d64afca89cf46d42c713e3d2dd398556944cc5f4280523979a9925318d9f2a08de1849be88362c877a43fb2cdd99303dcc47b8bd1476aa332abd59ec63e1746b6a7256332b1117b453a47a1aae564b0adaa785ec78ac2be71d3d13d85126cadf62050815b0020d879de0a9dec830a6890269c77352f4338b8c10409e4f8c55a0432a28b5bf883fa00e2c06d2bf950ec05c3c2a2322d04330a1628eb83e8e45e53efb18f64b7229c8fe6b304d858ec1ad5f35b6125f0d6f4548b29fcdc3d35432254b40374cd1b175da0743111811b50129cf66e59514d8a41495f7d47c8c83f756a82b945c641b2ffeebc33e39f425a5e4325d7ffbfea72135d04603d8d8f6536a1ac3baab45b2128e10d4f9c2b9fac759910679d6ee1524ef6bb81e23c3c71cbe757dca2e20a9c90a323742cfd8986833d05d71693f92ed9d3d1f8862f2a3c4c27a936886c611ab1e1316798337318e3f2c37d9dd922ce13851b3d9df7a1cd61dbd632bc');
CREATE TABLE node_meta (
        one INTEGER PRIMARY KEY CHECK (one = 0),
        node_id BLOB NOT NULL,
        next_msg INTEGER NOT NULL,
        next_sweep INTEGER NOT NULL,
        clock_s INTEGER NOT NULL
    );
INSERT INTO node_meta VALUES(0,X'f5d8d41ef6611ba54dc39108e7b571b9',3,1796361190870241,1796361130);
CREATE TABLE timers (
        at INTEGER NOT NULL,
        timer BLOB NOT NULL,
        n INTEGER NOT NULL CHECK (n > 0),
        PRIMARY KEY (at, timer)
    ) WITHOUT ROWID;
INSERT INTO timers VALUES(1796368610124314,X'8202a0',1);
CREATE TABLE seen (
        src BLOB NOT NULL,
        id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        digest BLOB NOT NULL,
        PRIMARY KEY (src, id)
    ) WITHOUT ROWID;
INSERT INTO seen VALUES(X'c0c4cea72a9d84625fa9c44469d6a8f2',X'0bb61c35a1466ab3',1796361732364647,X'70a474eec99c6dfd');
INSERT INTO seen VALUES(X'c0c4cea72a9d84625fa9c44469d6a8f2',X'de00b1ddef97ebc8',1796382732253692,X'2f890520c0fd3eff');
INSERT INTO seen VALUES(X'f5d8d41ef6611ba54dc39108e7b571b9',X'5c09dc591bf94e94',1796361732333639,X'166fea4f80a6dd8d');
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
        UPDATE mailbox_groups SET bytes = bytes + length(NEW.payload) + 128 WHERE tag = NEW.tag;
    END;
CREATE TRIGGER mailbox_log_out AFTER DELETE ON mailbox_log BEGIN
        UPDATE mailbox_groups SET bytes = bytes - length(OLD.payload) - 128 WHERE tag = OLD.tag;
    END;
CREATE INDEX mailbox_log_tag ON mailbox_log (tag);
CREATE INDEX mailbox_log_evict ON mailbox_log (tag, is_commit);
CREATE INDEX mailbox_log_at ON mailbox_log (at);
COMMIT;
