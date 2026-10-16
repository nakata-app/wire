import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, watch } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const WireInbox = async ({ client }) => {
	const spool = join(homedir(), ".nakata", "wire-opencode", String(process.pid));
	const parent = dirname(spool);
	let sessionID;
	let draining = false;
	let waitingNotified = false;

	const pending = () => (existsSync(spool) ? readdirSync(spool).filter((name) => name.endsWith(".json")).sort() : []);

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
			const names = pending();
			if (names.length === 0) return;
			if (!sessionID) {
				if (!waitingNotified) {
					waitingNotified = true;
					await client.tui.showToast({
						body: { message: `wire: ${names.length} mesaj bekliyor, bir oturum açınca teslim edilecek`, variant: "info" },
					});
				}
				return;
			}
			for (const name of names) {
				const path = join(spool, name);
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
	try {
		const { data } = await client.session.list();
		const roots = (data ?? []).filter((s) => s && !s.parentID);
		if (roots.length) {
			roots.sort((a, b) => (b.time?.updated ?? 0) - (a.time?.updated ?? 0));
			sessionID = roots[0].id;
		}
	} catch {
		// server hazir degilse eventler yakalar
	}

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
			if (event.type === "message.updated" && event.properties?.info?.sessionID) {
				await adopt(event.properties.info.sessionID);
			} else if (event.type === "session.created" && event.properties?.info?.id) {
				await adopt(event.properties.info.id);
			}
		},
	};
};
