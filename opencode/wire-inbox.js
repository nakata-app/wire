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

	// Olay-tabanli anlik teslim: spool'un ebeveynini izle (spool mesaj gelince
	// wire-mcp tarafindan olusturulur, bu yuzden ebeveyni izlemek gerekir).
	// macOS FSEvents recursive izlemeyi destekler, alt pid klasorunu de yakalar.
	try {
		mkdirSync(parent, { recursive: true });
		const w = watch(parent, { recursive: true }, () => {
			drain().catch(() => {});
		});
		w.unref?.();
	} catch {
		// watch kurulamazsa poll yine yakalar
	}

	// Fallback poll: watch nadiren olay kacirirsa mesaj kaybolmasin (seyrek, 5sn).
	setInterval(drain, 5000).unref?.();

	// Baslangicta birikmis mesaj varsa hemen dene.
	drain().catch(() => {});

	return {
		event: async ({ event }) => {
			if (event.type === "message.updated" && event.properties?.info?.sessionID) {
				sessionID = event.properties.info.sessionID;
				drain().catch(() => {});
			} else if (event.type === "session.created" && event.properties?.info?.id) {
				sessionID = event.properties.info.id;
				drain().catch(() => {});
			}
		},
	};
};
