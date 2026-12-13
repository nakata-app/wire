import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  watch,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const WireInbox = async ({ client }) => {
  const overrideRoot = process.env.WIRE_OPENCODE_SPOOL_DIR;
  const root = overrideRoot || join(homedir(), ".wire", "opencode");
  const spool = join(root, String(process.pid));
  const legacySpool = overrideRoot
    ? null
    : join(homedir(), ".nakata", "wire-opencode", String(process.pid));
  const parent = dirname(spool);
  let sessionID;
  let draining = false;
  let waitingNotified = false;

  const pendingFiles = () => {
    const out = [];
    for (const dir of legacySpool ? [spool, legacySpool] : [spool]) {
      if (!existsSync(dir)) continue;
      for (const name of readdirSync(dir)
        .filter((n) => n.endsWith(".json"))
        .sort()) {
        out.push(join(dir, name));
      }
    }
    return out;
  };

  // Bir sessionID yalniz KOK oturumsa (parentID yok) wire hedefi olur.
  // Arka plan subagent/child oturumlari (parentID dolu) mesaji CALAMAZ.
  const isRoot = async (id) => {
    try {
      const { data, error } = await client.session.get({ path: { id } });
      if (error || !data) return false;
      return !data.parentID;
    } catch {
      return false;
    }
  };

  const adopt = async (id) => {
    if (!id || id === sessionID) return;
    if (await isRoot(id)) {
      sessionID = id;
      drain().catch(() => {});
    }
  };

  const drain = async () => {
    if (draining) return;
    draining = true;
    try {
      const paths = pendingFiles();
      if (paths.length === 0) return;
      if (!sessionID) {
        if (!waitingNotified) {
          waitingNotified = true;
          await client.tui.showToast({
            body: {
              message: `wire: ${paths.length} mesaj bekliyor, bir oturum açınca teslim edilecek`,
              variant: "info",
            },
          });
        }
        return;
      }
      for (const path of paths) {
        let text;
        try {
          ({ text } = JSON.parse(readFileSync(path, "utf8")));
        } catch {
          rmSync(path, { force: true });
          continue;
        }
        const result = await client.session.promptAsync({
          path: { id: sessionID },
          body: { parts: [{ type: "text", text }] },
        });
        if (result.error) return;
        rmSync(path, { force: true });
      }
      waitingNotified = false;
    } catch {
      return;
    } finally {
      draining = false;
    }
  };

  // Baslangicta acik kok oturumu bul: event beklemeden hedef belli olsun
  // ("oturum acik ama henuz event gelmedi" bosluğunu kapatir).
  // DİKKAT: init'i asla bloklama — opencode plugin export'a await eder;
  // cagri donmezse TUI siyah ekranda kalir. Fire-and-forget + kisa timeout.
  const listed = Promise.race([
    client.session.list(),
    new Promise((resolve) => {
      const t = setTimeout(() => resolve({ data: null }), 2000);
      t.unref?.();
    }),
  ]);
  listed
    .then(({ data }) => {
      const roots = (data ?? []).filter((s) => s && !s.parentID);
      if (roots.length) {
        roots.sort((a, b) => (b.time?.updated ?? 0) - (a.time?.updated ?? 0));
        sessionID = roots[0].id;
      }
    })
    .catch(() => {
      // server hazir degilse eventler yakalar
    });

  // Olay-tabanli anlik teslim: spool'un ebeveynini izle (spool mesaj gelince
  // wire-mcp tarafindan olusturulur). macOS FSEvents recursive izler.
  try {
    mkdirSync(parent, { recursive: true });
    const w = watch(parent, { recursive: true }, () => {
      drain().catch(() => {});
    });
    w.unref?.();
  } catch {
    // watch kurulamazsa poll yine yakalar
  }

  // Fallback poll: watch nadiren olay kacirirsa mesaj kaybolmasin (seyrek).
  setInterval(drain, 5000).unref?.();

  drain().catch(() => {});

  return {
    event: async ({ event }) => {
      if (
        event.type === "message.updated" &&
        event.properties?.info?.sessionID
      ) {
        await adopt(event.properties.info.sessionID);
      } else if (
        event.type === "session.created" &&
        event.properties?.info?.id
      ) {
        await adopt(event.properties.info.id);
      }
    },
  };
};
