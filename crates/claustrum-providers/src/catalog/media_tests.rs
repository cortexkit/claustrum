use super::*;

#[test]
fn only_d_id_uses_basic_pair_key_entry() {
    let rows: Vec<_> = API_KEY_PROVIDERS
        .iter()
        .filter(|row| row.entry == KeyEntry::BasicPair)
        .map(|row| row.key)
        .collect();
    assert_eq!(rows, ["d-id"]);
}

#[test]
fn basic_pair_entry_rejects_empty_parts_and_control_characters() {
    let row = api_key_provider("d-id").unwrap();
    for input in [
        "no-colon",
        ":password",
        "user:",
        "user:pass\0word",
        "user:pass\nword",
    ] {
        assert!(row.key_for_storage(input).is_err());
    }
    // An empty or whitespace-only paste is already refused here with the pair
    // message, so the login paths must keep that message for this row.
    for input in ["", "   ", " \t\n "] {
        assert_eq!(
            row.key_for_storage(input),
            Err("Paste the API key as username:password.")
        );
    }
    // Surrounding whitespace, such as a pasted line's newline, is trimmed before encoding.
    assert_eq!(
        row.key_for_storage("user:password\n").unwrap(),
        row.key_for_storage("user:password").unwrap()
    );
}

macro_rules! checks_media_row {
    ($test:ident, $key:literal, $hosts:expr, $doc:literal, $header:literal, $scheme:ident, $check:expr) => {
        #[test]
        fn $test() {
            let row = api_key_provider($key).unwrap();
            assert_eq!(row.default_id, concat!("apikey:", $key));
            assert_eq!(row.fusiform_provider_id, Some($key));
            assert_eq!(row.default_provider_ids, [$key]);
            assert_eq!(row.categories, [CredentialCategory::MediaProvider]);
            assert!(row.serves.is_empty());
            assert!(row.account_id_prompt.is_none());
            assert_eq!(row.hosts, $hosts);
            assert_eq!(row.hosts_doc, $doc);
            assert_eq!(
                row.auth,
                Some(AuthDescriptor {
                    header: $header,
                    scheme: AuthScheme::$scheme,
                })
            );
            assert_eq!(row.validation, $check);
        }
    };
}

checks_media_row!(
    speechify_checks_read_only_endpoint,
    "speechify",
    ["api.speechify.ai"],
    "https://docs.speechify.ai/build/api-reference/v1/voices/get",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.speechify.ai/v1/voices?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    topaz_checks_read_only_endpoint,
    "topaz",
    ["api.topazlabs.com"],
    "https://developer.topazlabs.com/reference/account/credits",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.topazlabs.com/account/v1/credits/balance",
        extra_headers: &[]
    }
);
checks_media_row!(
    removebg_checks_read_only_endpoint,
    "removebg",
    ["api.remove.bg"],
    "https://www.remove.bg/api",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.remove.bg/v1.0/account",
        extra_headers: &[]
    }
);
checks_media_row!(bria_stores_unvalidated_key, "bria", ["engine.prod.bria-api.com"], "https://docs.bria.ai/getting-started/authentication", "api_token", Raw, KeyValidation::Unvalidated { reason: "Bria's authenticated status GET needs an existing request ID; its verification GETs do not check API keys." });
checks_media_row!(
    mureka_checks_read_only_endpoint,
    "mureka",
    ["api.mureka.ai"],
    "https://platform.mureka.ai/docs/api/operations/get-v1-account-billing.html",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.mureka.ai/v1/account/billing",
        extra_headers: &[]
    }
);
checks_media_row!(
    beatoven_stores_unvalidated_key,
    "beatoven",
    ["public-api.beatoven.ai"],
    "https://github.com/Beatoven/public-api/blob/main/docs/api-spec.md",
    "authorization",
    Bearer,
    KeyValidation::Unvalidated {
        reason: "The documented status GET needs an existing composition task ID."
    }
);
checks_media_row!(
    soundverse_checks_read_only_endpoint,
    "soundverse",
    ["apiv2.soundverse.ai"],
    "https://platform.soundverse.ai/agents.md",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://apiv2.soundverse.ai/v1/account/balance",
        extra_headers: &[]
    }
);
checks_media_row!(soundraw_stores_unvalidated_key, "soundraw", ["soundraw.io"], "https://soundraw.io/blog/post/add-copyright-free-music-react-app-ai-music-api", "authorization", Bearer, KeyValidation::Unvalidated { reason: "The SOUNDRAW account GET returned a proxy refusal rather than an API authentication response." });
checks_media_row!(
    loudly_checks_read_only_endpoint,
    "loudly",
    ["soundtracks.loudly.com"],
    "https://www.loudly.com/developers",
    "api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://soundtracks.loudly.com/b2b/account/limits",
        extra_headers: &[]
    }
);
checks_media_row!(
    ideogram_checks_read_only_endpoint,
    "ideogram",
    ["api.ideogram.ai"],
    "https://developer.ideogram.ai/v2/api-reference/account/invoices",
    "api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.ideogram.ai/v2/account/invoices",
        extra_headers: &[]
    }
);
checks_media_row!(wellsaid_stores_unvalidated_key, "wellsaid", ["api.wellsaidlabs.com"], "https://docs.wellsaidlabs.com/reference/available-voice-avatars", "x-api-key", Raw, KeyValidation::Unvalidated { reason: "WellSaid's public voice-avatar reference is inactive; a general-purpose key check could not be verified." });

checks_media_row!(
    cartesia_checks_read_only_endpoint,
    "cartesia",
    ["api.cartesia.ai"],
    "https://docs.cartesia.ai/api-reference/voices/list",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.cartesia.ai/voices?limit=1",
        extra_headers: &[("cartesia-version", "2026-08-14")]
    }
);
checks_media_row!(
    deepgram_checks_read_only_endpoint,
    "deepgram",
    ["api.deepgram.com"],
    "https://developers.deepgram.com/reference/manage/projects/list",
    "authorization",
    Token,
    KeyValidation::GetEndpoint {
        url: "https://api.deepgram.com/v1/projects",
        extra_headers: &[]
    }
);
checks_media_row!(
    assemblyai_checks_read_only_endpoint,
    "assemblyai",
    ["api.assemblyai.com", "api.eu.assemblyai.com"],
    "https://www.assemblyai.com/docs/pre-recorded-audio/api-reference/transcripts/list",
    "authorization",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.assemblyai.com/v2/transcript?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    speechmatics_checks_read_only_endpoint,
    "speechmatics",
    [
        "au.rt.speechmatics.com",
        "au1.asr.api.speechmatics.com",
        "eu.rt.speechmatics.com",
        "eu1.asr.api.speechmatics.com",
        "eu2.asr.api.speechmatics.com",
        "global.rt.speechmatics.com",
        "us.rt.speechmatics.com",
        "us1.asr.api.speechmatics.com",
        "us2.asr.api.speechmatics.com"
    ],
    "https://docs.speechmatics.com/get-started/authentication",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://eu1.asr.api.speechmatics.com/v2/jobs/?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    revai_checks_read_only_endpoint,
    "revai",
    ["api.rev.ai"],
    "https://docs.rev.ai/api/asynchronous/reference",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.rev.ai/speechtotext/v1/account",
        extra_headers: &[]
    }
);
checks_media_row!(
    gladia_checks_read_only_endpoint,
    "gladia",
    ["api.gladia.io"],
    "https://docs.gladia.io/api-reference/v2/pre-recorded/list",
    "x-gladia-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.gladia.io/v2/pre-recorded?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    soniox_checks_read_only_endpoint,
    "soniox",
    ["api.soniox.com"],
    "https://soniox.com/docs/stt/api-reference/models/get_models",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.soniox.com/v1/models",
        extra_headers: &[]
    }
);
checks_media_row!(
    resemble_checks_read_only_endpoint,
    "resemble",
    ["app.resemble.ai", "f.cluster.resemble.ai"],
    "https://docs.resemble.ai/api-reference",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://app.resemble.ai/api/v2/account",
        extra_headers: &[]
    }
);
checks_media_row!(
    fish_audio_checks_read_only_endpoint,
    "fish-audio",
    ["api.fish.audio"],
    "https://docs.fish.audio/developer-guide/getting-started/api-key",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.fish.audio/apikey/self",
        extra_headers: &[]
    }
);
checks_media_row!(
    murf_checks_read_only_endpoint,
    "murf",
    ["api.murf.ai"],
    "https://murf.ai/api/docs/api-reference/voices/get-voices",
    "api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.murf.ai/v1/speech/voices?model=gen3",
        extra_headers: &[]
    }
);
checks_media_row!(
    inworld_checks_read_only_endpoint,
    "inworld",
    ["api.inworld.ai"],
    "https://docs.inworld.ai/portal/api-key-auth",
    "authorization",
    Basic,
    KeyValidation::GetEndpoint {
        url: "https://api.inworld.ai/voices/v1/voices?pageSize=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    rime_stores_unvalidated_key,
    "rime",
    ["coda.api.rime.ai", "mist.api.rime.ai", "users.rime.ai"],
    "https://docs.rime.ai/docs/api-cheat-sheet",
    "authorization",
    Bearer,
    KeyValidation::Unvalidated {
        reason: "Rime's documented GET voice lists are public and do not check the key."
    }
);

checks_media_row!(
    heygen_checks_read_only_endpoint,
    "heygen",
    ["api.heygen.com"],
    "https://developers.heygen.com/docs/reference/list-avatar-groups",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.heygen.com/v3/avatars?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    d_id_checks_read_only_endpoint,
    "d-id",
    ["api.d-id.com"],
    "https://docs.d-id.com/reference/basic-authentication",
    "authorization",
    Basic,
    KeyValidation::GetEndpoint {
        url: "https://api.d-id.com/credits",
        extra_headers: &[]
    }
);
checks_media_row!(
    synthesia_checks_read_only_endpoint,
    "synthesia",
    ["api.synthesia.io"],
    "https://developers.synthesia.io/docs/video-api-reference/videos/list-videos",
    "authorization",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.synthesia.io/v2/videos",
        extra_headers: &[]
    }
);
checks_media_row!(
    tavus_checks_read_only_endpoint,
    "tavus",
    ["tavusapi.com"],
    "https://docs.tavus.io/api-reference/conversations/get-conversations",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://tavusapi.com/v2/conversations?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    pixverse_stores_unvalidated_key,
    "pixverse",
    ["app-api.pixverse.ai"],
    "https://docs.platform.pixverse.ai/start-here-2394989m0",
    "api-key",
    Raw,
    KeyValidation::Unvalidated {
        reason: "PixVerse reports invalid keys in the body of a successful HTTP response."
    }
);
checks_media_row!(
    vidu_checks_read_only_endpoint,
    "vidu",
    ["api.vidu.com"],
    "https://platform.vidu.com/docs/get-account-info",
    "authorization",
    Token,
    KeyValidation::GetEndpoint {
        url: "https://api.vidu.com/ent/v2/credits?show_detail=false",
        extra_headers: &[("content-type", "application/json")]
    }
);
checks_media_row!(higgsfield_stores_unvalidated_key, "higgsfield", ["api.higgsfield.ai"], "https://docs.higgsfield.ai/docs/authentication", "authorization", Key, KeyValidation::Unvalidated { reason: "The documented status GET needs an existing request ID; usage analytics requires an Enterprise plan." });
checks_media_row!(
    ltx_stores_unvalidated_key,
    "ltx",
    ["api.ltx.io"],
    "https://docs.ltx.video/quickstart",
    "authorization",
    Bearer,
    KeyValidation::Unvalidated {
        reason: "The documented status GET needs an existing video job ID."
    }
);
checks_media_row!(
    sync_checks_read_only_endpoint,
    "sync",
    ["api.sync.so"],
    "https://docs.sync.so/api-reference",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.sync.so/v2/models",
        extra_headers: &[]
    }
);
checks_media_row!(
    wavespeed_checks_read_only_endpoint,
    "wavespeed",
    ["api.wavespeed.ai"],
    "https://wavespeed.ai/docs/check-balance",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.wavespeed.ai/api/v3/balance",
        extra_headers: &[]
    }
);
checks_media_row!(
    segmind_checks_read_only_endpoint,
    "segmind",
    ["api.segmind.com"],
    "https://docs.segmind.com/docs/platform/account-and-billing-apis",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.segmind.com/v1/get-user-credits",
        extra_headers: &[]
    }
);
checks_media_row!(runware_stores_unvalidated_key, "runware", ["api.runware.ai", "ws-api.runware.ai"], "https://runware.ai/docs/models-api/authentication", "authorization", Bearer, KeyValidation::Unvalidated { reason: "The Runware model API uses POST for all REST requests; it does not document a GET key check." });

checks_media_row!(
    bfl_checks_read_only_endpoint,
    "bfl",
    ["api.bfl.ai", "api.eu.bfl.ai", "api.us.bfl.ai"],
    "https://docs.bfl.ai/.well-known/agent-skills/bfl/skill.md",
    "x-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.bfl.ai/v1/credits",
        extra_headers: &[]
    }
);
checks_media_row!(
    stability_checks_read_only_endpoint,
    "stability",
    ["api.stability.ai"],
    "https://docs.stability.ai/api-reference/index.md",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.stability.ai/v1/user/account",
        extra_headers: &[]
    }
);
checks_media_row!(
    recraft_checks_read_only_endpoint,
    "recraft",
    ["external.api.recraft.ai"],
    "https://www.recraft.ai/docs/api-reference/endpoints",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://external.api.recraft.ai/v1/users/me",
        extra_headers: &[]
    }
);
checks_media_row!(
    leonardo_checks_read_only_endpoint,
    "leonardo",
    ["cloud.leonardo.ai"],
    "https://docs.leonardo.ai/reference/getmodels",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://cloud.leonardo.ai/api/rest/v2/models",
        extra_headers: &[]
    }
);
checks_media_row!(
    krea_checks_read_only_endpoint,
    "krea",
    ["api.krea.ai"],
    "https://www.krea.ai/docs/api-reference/styles/search-styles",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.krea.ai/styles?filter=all",
        extra_headers: &[]
    }
);
checks_media_row!(
    freepik_checks_read_only_endpoint,
    "freepik",
    ["api.magnific.com"],
    "https://docs.magnific.com/api-reference/resources/get-all-resources",
    "x-magnific-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.magnific.com/v1/resources?limit=1",
        extra_headers: &[]
    }
);
checks_media_row!(
    photoroom_checks_read_only_endpoint,
    "photoroom",
    ["image-api.photoroom.com", "sdk.photoroom.com"],
    "https://docs.photoroom.com/getting-started/api-reference-openapi",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://image-api.photoroom.com/v2/account",
        extra_headers: &[]
    }
);
checks_media_row!(
    runway_checks_read_only_endpoint,
    "runway",
    ["api.dev.runwayml.com"],
    "https://docs.dev.runwayml.com/api",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://api.dev.runwayml.com/v1/model_catalog",
        extra_headers: &[("x-runway-version", "2024-11-06")]
    }
);
checks_media_row!(
    luma_checks_read_only_endpoint,
    "luma",
    ["agents.lumalabs.ai"],
    "https://docs.agents.lumalabs.ai/guides/usage/",
    "authorization",
    Bearer,
    KeyValidation::GetEndpoint {
        url: "https://agents.lumalabs.ai/v1/credits",
        extra_headers: &[]
    }
);
checks_media_row!(
    pika_checks_read_only_endpoint,
    "pika",
    ["api.dev.pika.art"],
    "https://dev.pika.art/models/pika/pikaframes/image-to-video",
    "x-api-key",
    Raw,
    KeyValidation::GetEndpoint {
        url: "https://api.dev.pika.art/billing/balance",
        extra_headers: &[]
    }
);
checks_media_row!(
    hedra_checks_read_only_endpoint,
    "hedra",
    ["api.hedra.com"],
    "https://www.hedra.com/docs/api-reference/v3/billing/get-balance",
    "authorization",
    Key,
    KeyValidation::GetEndpoint {
        url: "https://api.hedra.com/v3/balance",
        extra_headers: &[]
    }
);
