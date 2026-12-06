/**
 * voicecodec_lock - keeps sv_voicecodec on a safe value.
 *
 * Why (December 2026 Source 1 RCE reports): the client takes the voice codec and sample rate
 * from the server's svc_VoiceInit message (CClientState::ProcessVoiceInit -> Voice_Init) and,
 * for "vaudio_celt", loads the old CELT codec with a server-chosen sample rate; a malicious server
 * can use that to overflow the client's voice buffers. The engine builds svc_VoiceInit only from
 * the sv_voicecodec cvar (sv_main.cpp), so a server that keeps sv_voicecodec on "steam" never
 * makes its players load CELT. This plugin makes sure that stays true even if RCON, a config or
 * another plugin tries to change it.
 *
 * Cvars:
 *   sm_voicecodec_lock_enabled  1        enforce the codec
 *   sm_voicecodec_lock_value    "steam"  the codec to keep (allowed: steam, vaudio_opus, vaudio_speex;
 *                                        vaudio_celt is never accepted)
 *   sm_voicecodec_lock_webhook  1        also report blocked changes to Discord through the webhook in
 *                                        SourceCord's config (configs/sourcecord.cfg, "Discord" >
 *                                        "webhook_url"); needs the REST in Pawn extension (ripext).
 *                                        Without either, blocked changes are only logged.
 * The plugin never kicks or bans anyone: it only restores the cvar and reports.
 */
#include <sourcemod>
#undef REQUIRE_EXTENSIONS
#include <ripext>
#define REQUIRE_EXTENSIONS

#pragma semicolon 1
#pragma newdecls required

#define PLUGIN_VERSION "1.1.0"
#define WEBHOOK_INTERVAL 60.0

public Plugin myinfo =
{
	name = "Voice Codec Lock",
	author = "AgitationSkeleton",
	description = "Keeps sv_voicecodec on a safe codec (never CELT)",
	version = PLUGIN_VERSION,
	url = "https://github.com/AgitationSkeleton/SM-VoiceCodecLock"
};

ConVar g_cvCodec, g_cvEnabled, g_cvValue, g_cvWebhook;
bool g_bReverting;
float g_flLastWebhook = -1000.0;

public void OnPluginStart()
{
	CreateConVar("sm_voicecodec_lock_version", PLUGIN_VERSION, "Voice Codec Lock version", FCVAR_NOTIFY | FCVAR_DONTRECORD);
	g_cvEnabled = CreateConVar("sm_voicecodec_lock_enabled", "1", "Keep sv_voicecodec on sm_voicecodec_lock_value.", _, true, 0.0, true, 1.0);
	g_cvValue = CreateConVar("sm_voicecodec_lock_value", "steam", "Codec to keep: steam (default), vaudio_opus or vaudio_speex. vaudio_celt is refused.");
	g_cvWebhook = CreateConVar("sm_voicecodec_lock_webhook", "1", "Report blocked changes to Discord via the webhook_url in configs/sourcecord.cfg (needs ripext).", _, true, 0.0, true, 1.0);
	g_cvCodec = FindConVar("sv_voicecodec");
	if (g_cvCodec == null)
	{
		LogMessage("this game has no sv_voicecodec - nothing to lock");
		return;
	}
	g_cvCodec.AddChangeHook(OnCodecChanged);
	g_cvEnabled.AddChangeHook(OnSettingChanged);
	g_cvValue.AddChangeHook(OnSettingChanged);
	RegAdminCmd("sm_voicecodec_lock_status", Cmd_Status, ADMFLAG_GENERIC, "Show the locked voice codec state.");
	AutoExecConfig(true, "voicecodec_lock");
	Enforce("plugin start");
}

public void OnConfigsExecuted()
{
	Enforce("configs executed");
}

public void OnSettingChanged(ConVar cv, const char[] oldValue, const char[] newValue)
{
	Enforce("lock setting changed");
}

/** The codec to keep: the configured value if it is a known safe codec, else "steam". */
void Wanted(char[] out, int maxlen)
{
	g_cvValue.GetString(out, maxlen);
	TrimString(out);
	if (!StrEqual(out, "steam", false) && !StrEqual(out, "vaudio_opus", false) && !StrEqual(out, "vaudio_speex", false))
	{
		LogError("sm_voicecodec_lock_value \"%s\" is not an allowed codec - using \"steam\"", out);
		strcopy(out, maxlen, "steam");
	}
}

void Enforce(const char[] why)
{
	if (g_cvCodec == null || !g_cvEnabled.BoolValue)
		return;
	char want[32], cur[64];
	Wanted(want, sizeof(want));
	g_cvCodec.GetString(cur, sizeof(cur));
	if (StrEqual(cur, want, false))
		return;
	g_bReverting = true;
	g_cvCodec.SetString(want);
	g_bReverting = false;
	LogMessage("sv_voicecodec \"%s\" -> \"%s\" (%s)", cur, want, why);
}

public void OnCodecChanged(ConVar cv, const char[] oldValue, const char[] newValue)
{
	if (g_bReverting || !g_cvEnabled.BoolValue)
		return;
	char want[32];
	Wanted(want, sizeof(want));
	if (StrEqual(newValue, want, false))
		return;
	// someone changed it (RCON, a config, another plugin): put it back at once and leave a loud trace
	LogError("BLOCKED sv_voicecodec change \"%s\" -> \"%s\"; restored \"%s\". If you did not do this, check RCON access and plugins.",
		oldValue, newValue, want);
	g_bReverting = true;
	cv.SetString(want);
	g_bReverting = false;
	PrintToAdmins("[VoiceCodecLock] blocked a change of sv_voicecodec to \"%s\"", newValue);
	ReportWebhook(oldValue, newValue, want);
}

/** The webhook URL from SourceCord's own config (never stored in this plugin), or "". */
bool SourceCordWebhook(char[] url, int maxlen)
{
	url[0] = '\0';
	char path[PLATFORM_MAX_PATH];
	BuildPath(Path_SM, path, sizeof(path), "configs/sourcecord.cfg");
	if (!FileExists(path))
		return false;
	KeyValues kv = new KeyValues("SourceCord");
	bool ok = kv.ImportFromFile(path) && kv.JumpToKey("Discord", false);
	if (ok)
		kv.GetString("webhook_url", url, maxlen, "");
	delete kv;
	return url[0] != '\0' && StrContains(url, "https://", false) == 0;
}

/** Discord text: no mentions or code-block breakouts from the attempted value. */
void Sanitize(const char[] input, char[] out, int maxlen)
{
	strcopy(out, maxlen, input);
	ReplaceString(out, maxlen, "@", "(at)");
	ReplaceString(out, maxlen, "`", "'");
	ReplaceString(out, maxlen, "\n", " ");
}

void ReportWebhook(const char[] oldValue, const char[] newValue, const char[] restored)
{
	if (!g_cvWebhook.BoolValue || GetExtensionFileStatus("rip.ext") != 1)
		return;
	float now = GetEngineTime();
	if (now - g_flLastWebhook < WEBHOOK_INTERVAL)
		return;
	char url[512];
	if (!SourceCordWebhook(url, sizeof(url)))
		return;
	g_flLastWebhook = now;
	char host[128], port[16], oldS[64], newS[64], content[700];
	ConVar h = FindConVar("hostname");
	if (h != null)
		h.GetString(host, sizeof(host));
	ConVar p = FindConVar("hostport");
	if (p != null)
		p.GetString(port, sizeof(port));
	char hostS[160];
	Sanitize(host, hostS, sizeof(hostS));
	Sanitize(oldValue, oldS, sizeof(oldS));
	Sanitize(newValue, newS, sizeof(newS));
	FormatEx(content, sizeof(content),
		":warning: **Voice Codec Lock** on `%s` (port %s): blocked a change of `sv_voicecodec` from `%s` to `%s` and restored `%s`. If nobody on staff did this, check RCON access and installed plugins.",
		hostS, port, oldS, newS, restored);
	JSONObject payload = new JSONObject();
	payload.SetString("username", "Voice Codec Lock");
	payload.SetString("content", content);
	JSONObject mentions = new JSONObject();
	JSONArray parse = new JSONArray();
	mentions.Set("parse", parse);          // allowed_mentions: none
	payload.Set("allowed_mentions", mentions);
	delete parse;
	delete mentions;
	HTTPRequest req = new HTTPRequest(url);
	req.SetHeader("Content-Type", "application/json");
	req.Post(payload, OnWebhookDone);
	delete payload;
}

public void OnWebhookDone(HTTPResponse response, any value)
{
	if (response.Status != HTTPStatus_OK && response.Status != HTTPStatus_NoContent)
		LogError("webhook report failed (HTTP %d)", response.Status);
}

void PrintToAdmins(const char[] fmt, any ...)
{
	char msg[256];
	VFormat(msg, sizeof(msg), fmt, 2);
	for (int i = 1; i <= MaxClients; i++)
	{
		if (IsClientInGame(i) && !IsFakeClient(i) && CheckCommandAccess(i, "sm_voicecodec_lock_status", ADMFLAG_GENERIC))
			PrintToChat(i, "%s", msg);
	}
}

public Action Cmd_Status(int client, int args)
{
	char want[32], cur[64];
	Wanted(want, sizeof(want));
	if (g_cvCodec != null)
		g_cvCodec.GetString(cur, sizeof(cur));
	ReplyToCommand(client, "[VoiceCodecLock] enabled %d, sv_voicecodec \"%s\", locked to \"%s\"", g_cvEnabled.BoolValue, cur, want);
	return Plugin_Handled;
}
