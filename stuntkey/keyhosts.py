"""Which servers a well-known key variable belongs to.

`curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user` is
ordinary work. The same key sent to another company's server is how a key gets
out, and the command text shows it plainly: the variable's NAME says whose key
it is and the address says where it goes. This table is the first half of that.

`OWNERS`: variable name -> (the service in plain words, the domains its key may
go to; a domain covers its subdomains). Built from the recipes stuntkey ships
(tests/test_scriptguard.py fails when a recipe's variable is missing here or
its test server is not covered), plus the other usual names for the same keys.
It is a table in code, not read from the recipes, because the hook runs before
every command and must start fast.

A name that is NOT here (`API_KEY`, `MY_SERVICE_TOKEN`) has no known owner, so
nothing is refused for it: nobody can tell from the text where it may go. GitLab
is left out on purpose: many people run their own GitLab server.

The person can allow more servers (a company gateway, a GitHub Enterprise
server) in ~/.stuntkey/hook.json: {"key_hosts": ["github.example.com"]}. The
hook refuses an agent that touches that folder. `"key_hosts": ["*"]` turns the
where-does-it-go check off.
"""
from __future__ import annotations

import json
import os
import re

from .hooksec import lazy_re as _rx

# servers that pass a key on to the vendor it belongs to, by design
_GATEWAYS = ("gateway.ai.cloudflare.com", "ai-gateway.vercel.sh", "helicone.ai", "portkey.ai")
# many tools speak OpenAI's language to another AI service, with that service's key in OPENAI_API_KEY
_LIKE_OPENAI = ("openrouter.ai", "groq.com", "together.ai", "together.xyz", "deepseek.com", "mistral.ai", "x.ai",
                "fireworks.ai", "perplexity.ai", "deepinfra.com", "cerebras.ai", "googleapis.com", "nvidia.com",
                "router.huggingface.co", "models.github.ai", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com",
                "moonshot.ai", "moonshot.cn")
# the same for Anthropic's language: Z.AI's guide for Claude Code sets ANTHROPIC_BASE_URL to
# https://api.z.ai/api/anthropic with a Z.AI key (docs.z.ai/devpack/tool/claude)
_LIKE_ANTHROPIC = ("z.ai",)
_GITHUB = ("GitHub", ("github.com", "githubusercontent.com", "ghcr.io", "ghe.com", "github.ai",
                      "githubcopilot.com", "models.inference.ai.azure.com"))
_AWS = ("AWS", ("amazonaws.com", "amazonaws.com.cn", "aws.amazon.com", "api.aws",
                # storage services that take the AWS tools and AWS-named keys
                "cloudflarestorage.com", "digitaloceanspaces.com", "backblazeb2.com", "wasabisys.com",
                "linodeobjects.com", "storage.googleapis.com", "your-objectstorage.com", "scw.cloud", "vultrobjects.com"))
_CLOUDFLARE = ("Cloudflare", ("cloudflare.com", "cloudflarestorage.com"))
# not all of google.com: anybody can put a page of their own on script.google.com
_GOOGLE = ("Google", ("googleapis.com", "www.google.com", "maps.google.com", *_GATEWAYS))
_HF = ("Hugging Face", ("huggingface.co", "hf.co", "huggingface.cloud", "hf.space"))
_SLACK = ("Slack", ("slack.com", "slack-gov.com"))
_STRIPE = ("Stripe", ("stripe.com",))
_DISCORD = ("Discord", ("discord.com", "discordapp.com"))
_PAYPAL = ("PayPal", ("paypal.com",))


def _ai(name: str, *domains: str) -> tuple:
    return name, (*domains, *_GATEWAYS)


OWNERS: dict = {
    "GITHUB_TOKEN": _GITHUB, "GH_TOKEN": _GITHUB, "GITHUB_PAT": _GITHUB, "GH_PAT": _GITHUB,
    "GITHUB_ACCESS_TOKEN": _GITHUB, "GITHUB_API_TOKEN": _GITHUB,
    "GITHUB_PERSONAL_ACCESS_TOKEN": _GITHUB,
    "AWS_ACCESS_KEY_ID": _AWS, "AWS_SECRET_ACCESS_KEY": _AWS, "AWS_SESSION_TOKEN": _AWS,
    "CLOUDFLARE_API_TOKEN": _CLOUDFLARE, "CLOUDFLARE_API_KEY": _CLOUDFLARE, "CF_API_TOKEN": _CLOUDFLARE,
    "CF_API_KEY": _CLOUDFLARE, "CLOUDFLARE_KEYMAKER_TOKEN": _CLOUDFLARE,
    "GEMINI_API_KEY": _GOOGLE, "GOOGLE_API_KEY": _GOOGLE,
    "HF_TOKEN": _HF, "HUGGINGFACE_TOKEN": _HF, "HUGGING_FACE_HUB_TOKEN": _HF, "HUGGINGFACE_API_KEY": _HF,
    "SLACK_BOT_TOKEN": _SLACK, "SLACK_TOKEN": _SLACK, "SLACK_USER_TOKEN": _SLACK, "SLACK_APP_TOKEN": _SLACK,
    "STRIPE_SECRET_KEY": _STRIPE, "STRIPE_API_KEY": _STRIPE,
    "DISCORD_BOT_TOKEN": _DISCORD, "DISCORD_TOKEN": _DISCORD,
    "PAYPAL_CLIENT_ID": _PAYPAL, "PAYPAL_CLIENT_SECRET": _PAYPAL,
    "PAYPAL_SANDBOX_CLIENT_ID": _PAYPAL, "PAYPAL_SANDBOX_CLIENT_SECRET": _PAYPAL,
    "OPENAI_API_KEY": _ai("OpenAI", "openai.com", "openai.azure.com", "cognitiveservices.azure.com",
                          "services.ai.azure.com", *_LIKE_OPENAI),
    "ANTHROPIC_API_KEY": _ai("Anthropic", "anthropic.com", "claude.com", *_LIKE_ANTHROPIC),
    "GROQ_API_KEY": _ai("Groq", "groq.com"),
    "MISTRAL_API_KEY": _ai("Mistral", "mistral.ai"),
    "COHERE_API_KEY": _ai("Cohere", "cohere.com", "cohere.ai"),
    "DEEPSEEK_API_KEY": _ai("DeepSeek", "deepseek.com"),
    "OPENROUTER_API_KEY": _ai("OpenRouter", "openrouter.ai"),
    "TOGETHER_API_KEY": _ai("Together", "together.ai", "together.xyz"),
    "XAI_API_KEY": _ai("xAI", "x.ai"),
    "REPLICATE_API_TOKEN": _ai("Replicate", "replicate.com"),
    "ELEVENLABS_API_KEY": _ai("ElevenLabs", "elevenlabs.io"),
    "ASSEMBLYAI_API_KEY": ("AssemblyAI", ("assemblyai.com",)),
    "DEEPGRAM_API_KEY": ("Deepgram", ("deepgram.com",)),
    "AIRTABLE_API_KEY": ("Airtable", ("airtable.com",)),
    "BRAVE_API_KEY": ("Brave Search", ("brave.com",)),
    "EBAY_APP_ID": ("eBay", ("ebay.com",)), "EBAY_CERT_ID": ("eBay", ("ebay.com",)),
    "MAILGUN_API_KEY": ("Mailgun", ("mailgun.net", "mailgun.com")),
    "NETLIFY_AUTH_TOKEN": ("Netlify", ("netlify.com",)),
    "NOTION_TOKEN": ("Notion", ("notion.com", "notion.so")), "NOTION_API_KEY": ("Notion", ("notion.com", "notion.so")),
    "OPENWEATHER_API_KEY": ("OpenWeather", ("openweathermap.org",)),
    "PINECONE_API_KEY": ("Pinecone", ("pinecone.io",)),
    "POSTMARK_SERVER_TOKEN": ("Postmark", ("postmarkapp.com",)),
    "RESEND_API_KEY": ("Resend", ("resend.com",)),
    "SENDGRID_API_KEY": ("SendGrid", ("sendgrid.com",)),
    "SERPAPI_KEY": ("SerpApi", ("serpapi.com",)),
    "SPOTIFY_CLIENT_ID": ("Spotify", ("spotify.com",)), "SPOTIFY_CLIENT_SECRET": ("Spotify", ("spotify.com",)),
    "SUPABASE_ACCESS_TOKEN": ("Supabase", ("supabase.com",)),
    "TAVILY_API_KEY": ("Tavily", ("tavily.com",)),
    "TWILIO_ACCOUNT_SID": ("Twilio", ("twilio.com",)), "TWILIO_AUTH_TOKEN": ("Twilio", ("twilio.com",)),
    "VERCEL_TOKEN": ("Vercel", ("vercel.com",)),
}

_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".lan", ".localdomain", ".home.arpa")
# private networks by their published ranges (ip.is_private also counts ranges kept for documents and tests)
_HOME_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")
_UNKNOWN_RE = _rx(r"[\s${}%<>`()\[\]*]")          # a part that is filled in later: the text does not say


def host_of(address: str) -> str | None:
    """The server a literal web address names, lower case, or None when the text
    does not say (a variable in it) or it is not an address."""
    m = re.match(r"[A-Za-z][A-Za-z0-9+.\-]*://([^/?#\\\s]*)", address)
    if not m:
        return None
    host = m.group(1).rsplit("@", 1)[-1].lower()       # user:password@host: the host is what comes last
    if host.startswith("["):
        return host[1:].split("]", 1)[0] or None
    host = host.split(":", 1)[0]
    # an odd name (`\u00e9vil.example`, `my_host.example`) is still a name, and not the owner's
    return host.rstrip(".") or None if host and not _UNKNOWN_RE.search(host) else None


def is_local(host: str) -> bool:
    """This computer, a private network, or a one-word name (a Docker service)."""
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    if re.fullmatch(r"[0-9a-fx.]+", host) or ":" in host:
        import ipaddress
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            # `http://2130706433`, `http://0x7f.1`: an address in disguise, not a name.
            # (a plain word made of these letters, `cafe`, is a one-word name)
            return "." not in host and not re.match(r"\d", host)
        return ip.is_loopback or ip.is_unspecified or any(
            ip.version == n.version and ip in n for n in map(ipaddress.ip_network, _HOME_NETS))
    return "." not in host


def settings(home: str | None = None) -> dict:
    """~/.stuntkey/hook.json, or {}. A file saved by a Windows editor may start with a mark (BOM)."""
    try:
        with open(os.path.join(home or os.path.expanduser("~"), ".stuntkey", "hook.json"), "rb") as f:
            data = json.loads(f.read(65536).decode("utf-8-sig", "replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def clean_host(entry: str) -> str:
    """The server a person means by `gw.example.com`, `https://gw.example.com/v1`,
    `gw.example.com:8443` or `*.example.com`; "" when it is none of those. `*` stays."""
    text = entry.strip().lower()
    if text == "*" or re.search(r"\s", text):
        return "*" if text == "*" else ""
    host = host_of(text if "://" in text else "https://" + re.sub(r"\A(?:\*?\.)", "", text)) or ""
    return host if re.fullmatch(r"[a-z0-9.\-_:]+", host) else ""


def extra_hosts(home: str | None = None) -> tuple:
    """"key_hosts" in ~/.stuntkey/hook.json: servers the person allows for any key."""
    value = settings(home).get("key_hosts")
    value = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return tuple(h for h in (clean_host(e) for e in value if isinstance(e, str)) if h)


def _under(host: str, domains) -> bool:
    return any(d == "*" or host == d or host.endswith("." + d) for d in domains)


def may_go(host: str, name: str | None, extra: tuple = ()) -> bool:
    """May the key in variable `name` go to `host`? True when it is local, allowed
    by the person, the owner's own server, or when the owner is not known. With
    `name` None the question is about a whole keys file, which no single vendor owns."""
    if is_local(host) or _under(host, extra):
        return True
    if name is None:
        return False
    owner = OWNERS.get(name)
    return owner is None or _under(host, owner[1])
