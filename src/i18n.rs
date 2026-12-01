//! Lightweight RU/EN localization and detailed factor explanations for CLI/TUI.
use std::env;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}

impl Lang {
    pub fn parse(s: &str) -> Option<Self> {
        let lower = s.trim().to_ascii_lowercase();
        if lower.starts_with("ru") {
            Some(Self::Ru)
        } else if lower.starts_with("en") {
            Some(Self::En)
        } else {
            None
        }
    }

    pub fn detect(explicit: Option<&str>) -> Self {
        if let Some(s) = explicit.and_then(Self::parse) {
            return s;
        }
        for key in ["LLM_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = env::var(key) {
                if let Some(lang) = Self::parse(&val) {
                    return lang;
                }
            }
        }
        Self::Ru
    }

    pub fn toggle(self) -> Self {
        match self {
            Self::Ru => Self::En,
            Self::En => Self::Ru,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Ru => "RU",
            Self::En => "EN",
        }
    }
}

pub struct FactorInfo<'a> {
    pub title: &'a str,
    pub what: &'static str,
    pub impact: &'static str,
}

pub fn tr_status(lang: Lang, status: &str) -> &'static str {
    match (lang, status) {
        (Lang::Ru, "allow") => "ДОСТУП РАЗРЕШЁН",
        (Lang::Ru, "verify") => "ТРЕБУЕТСЯ ПРОВЕРКА",
        (Lang::Ru, "deny") => "ДОСТУП ЗАПРЕЩЁН",
        (Lang::Ru, "device_revoked") => "УСТРОЙСТВО ОТОЗВАНО",
        (Lang::Ru, "allowed_by_policy") => "разрешено политикой",
        (Lang::Ru, "review_required") => "нужна проверка",
        (Lang::Ru, "restricted") => "ограничено",
        (Lang::En, "allow") => "ALLOW",
        (Lang::En, "verify") => "VERIFY",
        (Lang::En, "deny") => "DENY",
        (Lang::En, "device_revoked") => "DEVICE REVOKED",
        (Lang::En, "allowed_by_policy") => "allowed by policy",
        (Lang::En, "review_required") => "review required",
        (Lang::En, "restricted") => "restricted",
        _ => "unknown",
    }
}

pub fn tr_mode(lang: Lang, mode: &str) -> &'static str {
    match (lang, mode) {
        (Lang::Ru, "shadow") => "shadow (наблюдение, без блокировок)",
        (Lang::Ru, "enforce") => "enforce (строгий контроль регионов)",
        (Lang::Ru, "strict") => "strict (максимальный контроль + репутация)",
        (Lang::En, "shadow") => "shadow (observe only)",
        (Lang::En, "enforce") => "enforce (regional enforcement)",
        (Lang::En, "strict") => "strict (strict + reputation required)",
        _ => "unknown",
    }
}

pub fn tr_reason(lang: Lang, reason: &str) -> String {
    match (lang, reason) {
        (Lang::Ru, "region_restricted") => "запрещённый регион".into(),
        (Lang::Ru, "country_unknown") => "страна не определена".into(),
        (Lang::Ru, "country_conflict") => "конфликт источников GeoIP".into(),
        (Lang::Ru, "anonymous_network") => "анонимная сеть / VPN / Tor".into(),
        (Lang::Ru, "hosting_network") => "хостинг / дата-центр".into(),
        (Lang::Ru, "reputation_unavailable") => "нет базы репутации IP".into(),
        (Lang::Ru, "country_changed") => "смена страны устройства".into(),
        (Lang::Ru, "scoped_review_approved") => "одобрено ручной проверкой".into(),
        (Lang::Ru, "client_proxy_env_advisory") => "переменные прокси на клиенте (уведомление)".into(),
        (Lang::Ru, "client_vpn_interface_advisory") => "обнаружен VPN-интерфейс на клиенте".into(),
        (Lang::Ru, "client_timezone_mismatch_advisory") => "таймзона клиента не совпадает со страной IP".into(),
        (Lang::En, "client_timezone_mismatch_advisory") => "client timezone differs from IP country".into(),
        (Lang::Ru, "impossible_travel") => "невозможное перемещение (смена страны быстрее 900 км/ч)".into(),
        (Lang::En, "impossible_travel") => "impossible travel (>900 km/h between sessions)".into(),
        (Lang::Ru, "asn_rotation_advisory") => "частая смена провайдеров/ASN за 24ч".into(),
        (Lang::En, "asn_rotation_advisory") => "frequent ASN rotation in 24h".into(),
        (Lang::Ru, "hosting_vpn_synergy_advisory") => "комбинация хостинга и признаков VPN/таймзоны".into(),
        (Lang::En, "hosting_vpn_synergy_advisory") => "hosting ASN + client VPN/timezone mismatch".into(),
        (Lang::Ru, "rtt_distance_anomaly_advisory") => "аномально низкий RTT для страны IP (физика сети)".into(),
        (Lang::En, "rtt_distance_anomaly_advisory") => "physically impossible RTT for IP country".into(),
        _ => reason.to_string(),
    }
}

pub fn tr_value(lang: Lang, raw: &str) -> String {
    match (lang, raw) {
        (Lang::Ru, "null") => "нет данных".into(),
        (Lang::Ru, "true") => "да".into(),
        (Lang::Ru, "false") => "нет".into(),
        (Lang::Ru, "registered") => "зарегистрировано".into(),
        (Lang::Ru, "revoked") => "отозвано".into(),
        _ => raw.to_string(),
    }
}

pub fn factor_info<'a>(lang: Lang, factor: &'a str) -> FactorInfo<'a> {
    match (lang, factor) {
        (Lang::Ru, "device_identity") => FactorInfo {
            title: "Идентификация устройства",
            what: "Проверяет, зарегистрирован ли Ed25519-ключ этого устройства на шлюзе и не отозван ли он администратором.",
            impact: "Если устройство отозвано, доступ полностью блокируется (device_revoked) независимо от региона.",
        },
        (Lang::Ru, "ip_country") => FactorInfo {
            title: "Страна по IP-адресу",
            what: "Код страны (ISO 3166-1 alpha-2), определённый по внешнему IP клиента через Cloudflare или локальную базу MaxMind GeoIP.",
            impact: "Если страна не определена (null), в режимах enforce/strict добавляется риск-порог +50 и требуется проверка.",
        },
        (Lang::Ru, "country_source") => FactorInfo {
            title: "Источник определения страны",
            what: "Показывает, откуда получена страна: заголовок Cloudflare (CF-IPCountry), база MaxMind MMDB или оба источника.",
            impact: "Информационное поле. Помогает понять, почему страна определена тем или иным образом.",
        },
        (Lang::Ru, "alternate_country") => FactorInfo {
            title: "Альтернативный источник страны",
            what: "Второй код страны, если Cloudflare и локальная база MaxMind расходятся во мнении.",
            impact: "Если отличается от основной страны, срабатывает фактор country_conflict.",
        },
        (Lang::Ru, "country_conflict") => FactorInfo {
            title: "Конфликт источников страны",
            what: "Фиксирует расхождение между страной от Cloudflare и страной из локальной базы GeoIP.",
            impact: "В режимах enforce/strict поднимает риск до 60 и переводит запрос в статус verify (нужна проверка).",
        },
        (Lang::Ru, "blocked_country_match") => FactorInfo {
            title: "Совпадение со списком запрещённых стран",
            what: "Проверяет, входит ли определённая страна (или альтернативная) в переменную BLOCKED_COUNTRIES (по умолчанию RU).",
            impact: "При совпадении риск становится 100, а решение — deny (в shadow-режиме только фиксируется).",
        },
        (Lang::Ru, "allowlist_enabled") => FactorInfo {
            title: "Включён ли белый список стран",
            what: "Показывает, задан ли на сервере явный список разрешённых стран ALLOWED_COUNTRIES.",
            impact: "Если включён, доступ разрешается только из стран этого списка.",
        },
        (Lang::Ru, "outside_allowlist") => FactorInfo {
            title: "Страна вне белого списка",
            what: "Проверяет, находится ли страна клиента за пределами разрешённого списка ALLOWED_COUNTRIES.",
            impact: "При true риск становится 100, а расчётное решение — deny.",
        },
        (Lang::Ru, "asn") => FactorInfo {
            title: "Номер автономной системы (ASN)",
            what: "Идентификатор интернет-провайдера или облачного хостинга по базе MaxMind ASN.",
            impact: "Используется для привязки ручных одобрений (approve) к конкретной сети и анализа в журнале.",
        },
        (Lang::Ru, "reputation_available") => FactorInfo {
            title: "Доступность базы репутации IP",
            what: "Показывает, подключена ли на сервере база GeoIP2 Anonymous IP (GEO_ANONYMOUS_DB).",
            impact: "В режиме strict отсутствие базы репутации переводит доступ в статус verify.",
        },
        (Lang::Ru, "anonymous_network") => FactorInfo {
            title: "Анонимная сеть (VPN / Proxy / Tor)",
            what: "Отметка из базы репутации о том, что IP принадлежит известному VPN, публичному прокси или выходному узлу Tor.",
            impact: "Если true и включён VERIFY_ANONYMOUS, риск поднимается до 50 и требуется проверка (verify).",
        },
        (Lang::Ru, "hosting_network") => FactorInfo {
            title: "Хостинг / дата-центр",
            what: "Отметка о том, что IP-адрес принадлежит облачному провайдеру или дата-центру (а не домашнему/мобильному провайдеру).",
            impact: "В режиме strict поднимает риск до 30 и требует ручной проверки.",
        },
        (Lang::Ru, "previous_accepted_country") => FactorInfo {
            title: "Предыдущая разрешённая страна",
            what: "Страна последней успешной сессии этого устройства, сохранившаяся в истории БД.",
            impact: "Служит базой для сравнения при отслеживании смены страны.",
        },
        (Lang::Ru, "country_changed") => FactorInfo {
            title: "Смена страны устройства",
            what: "Показывает, отличается ли текущая страна от страны предыдущей успешной сессии.",
            impact: "При смене страны добавляется +25 баллов (требует проверки, если включён VERIFY_COUNTRY_CHANGE).",
        },
        (Lang::Ru, "impossible_travel") => FactorInfo {
            title: "Невозможная скорость перемещения",
            what: "Проверяет расстояние между страной предыдущей сессии и текущей страной с учётом прошедшего времени (>900 км/ч при дистанции >500 км).",
            impact: "Добавляет +35 баллов и переводит запрос в verify в режимах enforce/strict.",
        },
        (Lang::Ru, "asn_rotation") => FactorInfo {
            title: "Ротация провайдеров (ASN) за 24ч",
            what: "Фиксирует 4 и более разных ASN у одного устройства за последние 24 часа (признак переключения прокси/VPN).",
            impact: "Добавляет +20 баллов; в режиме strict требует проверки (verify).",
        },
        (Lang::Ru, "hosting_vpn_synergy") => FactorInfo {
            title: "Синергия: хостинг + VPN/таймзона",
            what: "Срабатывает, когда IP принадлежит дата-центру/хостингу и одновременно на клиенте виден VPN-интерфейс или несовпадающий часовой пояс.",
            impact: "Добавляет +15 бонусных баллов к риску как подтверждённая комбинация признаков VPN.",
        },
        (Lang::Ru, "rtt_distance_anomaly") => FactorInfo {
            title: "Физика сети: аномальный RTT",
            what: "Сравнивает реальный пинг (RTT) до сервера с минимально возможным временем прохождения света в оптоволокне до страны IP.",
            impact: "Если клиент по IP «за океаном» (>3000 км), а задержка физически слишком мала — добавляет +30 баллов.",
        },
        (Lang::En, "rtt_distance_anomaly") => FactorInfo {
            title: "Network Physics: RTT Anomaly",
            what: "Compares measured client-to-server RTT against the speed-of-light fiber minimum for the IP country.",
            impact: "Adds +30 points when RTT is physically faster than fiber distance (>3000 km) allows.",
        },
        (Lang::Ru, "verify_country_change") => FactorInfo {
            title: "Политика проверки смены страны",
            what: "Настройка сервера VERIFY_COUNTRY_CHANGE: требовать ли ручное подтверждение при переезде устройства в другую страну.",
            impact: "Если false, смена страны не переводит запрос в verify.",
        },
        (Lang::Ru, "verify_anonymous") => FactorInfo {
            title: "Политика проверки анонимных сетей",
            what: "Настройка сервера VERIFY_ANONYMOUS: отправлять ли на проверку IP из VPN/Proxy/Tor в режиме enforce.",
            impact: "В режиме strict проверка анонимных сетей включена всегда.",
        },
        (Lang::Ru, "scoped_review_present") => FactorInfo {
            title: "Наличие ручного одобрения",
            what: "Есть ли в базе активное разрешение администратора (approve) именно для этого устройства, страны и ASN.",
            impact: "Позволяет пропустить запросы, попавшие в статус verify (но не deny).",
        },
        (Lang::Ru, "scoped_review_applied") => FactorInfo {
            title: "Применено ли ручное одобрение",
            what: "Показывает, изменило ли ручное одобрение итоговое решение политики с verify на allow.",
            impact: "Никогда не отменяет запрет по стране (deny) или конфликт GeoIP.",
        },
        (Lang::Ru, "client_report_shared") => FactorInfo {
            title: "Отчёт диагностики CLI",
            what: "Передаёт ли клиент базовые технические сигналы (ОС, архитектура, версия, локаль, таймзона, наличие прокси/VPN).",
            impact: "Если выключено (false), клиентские поля ниже не передаются на сервер.",
        },
        (Lang::Ru, "client_proxy_env_present") => FactorInfo {
            title: "Переменные прокси на клиенте",
            what: "Наличие HTTP_PROXY / HTTPS_PROXY / ALL_PROXY в окружении клиента (передаётся только факт true/false).",
            impact: "Только информационный флаг (advisory): не повышает риск и не блокирует доступ.",
        },
        (Lang::Ru, "client_vpn_interface_hint") => FactorInfo {
            title: "Признак VPN-интерфейса на клиенте",
            what: "Эвристическая проверка наличия сетевых интерфейсов вроде tun/wg/tap на устройстве (имена не передаются).",
            impact: "Только информационный флаг: не влияет на риск-балл и решение.",
        },
        (Lang::Ru, "client_timezone") => FactorInfo {
            title: "Часовой пояс клиента",
            what: "Системная IANA-таймзона (например, Europe/Moscow).",
            impact: "Используется для проверки несоответствия стране IP (client_timezone_mismatch).",
        },
        (Lang::Ru, "client_timezone_mismatch") => FactorInfo {
            title: "Несоответствие таймзоны и страны IP",
            what: "Сравнивает часовой пояс устройства со страной, определённой по IP-адресу (например, IP в NL, а таймзона Europe/Moscow).",
            impact: "Консультативный сигнал: предупреждает о возможном использовании VPN/прокси, но сам по себе не блокирует доступ.",
        },
        (Lang::En, "client_timezone_mismatch") => FactorInfo {
            title: "Timezone vs IP Country Mismatch",
            what: "Compares the client's IANA timezone against the observed IP country.",
            impact: "Advisory signal: flags potential VPN/proxy usage without blocking access on its own.",
        },
        (Lang::Ru, "client_locale") => FactorInfo {
            title: "Язык / локаль ОС",
            what: "Системная локаль клиента, если включена передача диагностики.",
            impact: "Не используется для расчёта риска или блокировки.",
        },
        (Lang::Ru, "client_os") => FactorInfo {
            title: "Операционная система клиента",
            what: "Название ОС клиента (windows, linux, macos).",
            impact: "Не используется для расчёта риска или блокировки.",
        },
        (Lang::Ru, "client_arch") => FactorInfo {
            title: "Архитектура процессора",
            what: "Архитектура клиента (x86_64, aarch64).",
            impact: "Не используется для расчёта риска или блокировки.",
        },
        (Lang::Ru, "client_version") => FactorInfo {
            title: "Версия CLI-клиента",
            what: "Версия бинарника llm, отправившего запрос.",
            impact: "Используется только для диагностики совместимости.",
        },
        (Lang::Ru, "inference_request_proof_required") => FactorInfo {
            title: "Обязательная подпись запросов (Ed25519)",
            what: "Настройка сервера REQUIRE_REQUEST_PROOF: требуется ли криптографическая подпись каждого запроса к модели.",
            impact: "Защищает токен сессии от перехвата/повтора; не является региональным фактором.",
        },
        // English fallback & detailed explanations
        (Lang::En, "device_identity") => FactorInfo {
            title: "Device Identity",
            what: "Checks whether this device's Ed25519 public key is registered on the gateway and not revoked.",
            impact: "A revoked device is immediately blocked (device_revoked) regardless of region.",
        },
        (Lang::En, "ip_country") => FactorInfo {
            title: "Observed IP Country",
            what: "ISO 3166-1 alpha-2 country code resolved from Cloudflare edge headers or local MaxMind GeoIP DB.",
            impact: "Unknown country (null) adds a score floor of 50 and triggers verify in enforced modes.",
        },
        (Lang::En, "blocked_country_match") => FactorInfo {
            title: "Blocked Country Match",
            what: "Checks whether the observed (or alternate) country matches BLOCKED_COUNTRIES (default: RU).",
            impact: "Sets risk score floor to 100 and calculated decision to deny.",
        },
        (Lang::En, "country_conflict") => FactorInfo {
            title: "GeoIP Source Conflict",
            what: "Detects disagreement between Cloudflare CF-IPCountry and local MaxMind country lookup.",
            impact: "Sets risk score floor to 60 and requires manual review (verify) in enforced modes.",
        },
        (Lang::En, "anonymous_network") => FactorInfo {
            title: "Anonymous Network (VPN/Proxy/Tor)",
            what: "Indicates whether the IP appears in the configured GeoIP2 Anonymous IP database.",
            impact: "Adds a score floor of 50 and triggers verify when VERIFY_ANONYMOUS or strict mode is active.",
        },
        (Lang::En, "hosting_network") => FactorInfo {
            title: "Hosting / Datacenter Network",
            what: "Indicates whether the IP belongs to a cloud hosting provider or datacenter.",
            impact: "In strict mode, adds a score floor of 30 and requires review.",
        },
        (Lang::En, "country_changed") => FactorInfo {
            title: "Country Changed",
            what: "Compares the current IP country against the device's last accepted session country.",
            impact: "Adds a score floor of 40 and triggers verify if VERIFY_COUNTRY_CHANGE is enabled.",
        },
        _ => FactorInfo {
            title: factor,
            what: if lang == Lang::Ru {
                "Фактор политики доступа, переданный шлюзом."
            } else {
                "Policy evaluation factor reported by the gateway."
            },
            impact: if lang == Lang::Ru {
                "Смотрите поле «Примечание сервера» и значение «Порог риска (score floor)»."
            } else {
                "See the server note and score floor for its effect on the decision."
            },
        },
    }
}

pub fn tr_server_text(lang: Lang, text: &str) -> String {
    if lang == Lang::En {
        return text.to_string();
    }
    match text {
        "Device access was revoked. Contact the administrator to resolve the account status." =>
            "Доступ устройства отозван. Обратитесь к администратору для восстановления.".into(),
        "The observed region is restricted by policy. If the lookup is incorrect, contact the administrator to review the GeoIP data." =>
            "Наблюдаемый регион ограничен политикой. Если страна определена неверно, попросите администратора проверить базы GeoIP.".into(),
        "Contact the administrator for network verification. A manual review cannot override a prohibited or unknown region." =>
            "Обратитесь к администратору для подтверждения сети. Ручное одобрение не отменяет запрещённый или неизвестный регион.".into(),
        "Network reputation data is unavailable. The administrator can check the configured database." =>
            "База репутации IP недоступна. Администратор может подключить GeoIP2 Anonymous IP MMDB.".into(),
        "Shadow mode only observes the regional policy; it does not enforce the calculated decision." =>
            "Режим shadow только наблюдает за политикой: расчётные блокировки сейчас не применяются.".into(),
        "Current snapshot for this registered device and request; not proof of physical location." =>
            "Текущий снимок для зарегистрированного устройства и запроса; не является доказательством физического местоположения.".into(),
        "Does not create a model session or guarantee availability, quotas, or future access." =>
            "Не создаёт сессию инференса и не гарантирует доступность моделей, квоты или будущий доступ.".into(),
        "Upstream WAF decisions and other external checks are not visible." =>
            "Решения внешнего WAF (например, Cloudflare) и прочие внешние проверки здесь не видны.".into(),
        "Optional CLI fields are current self-reported hints; existing model sessions may carry an earlier proxy advisory." =>
            "Опциональные поля CLI — текущие подсказки клиента; уже открытые сессии могут хранить более ранние флаги прокси.".into(),
        "The reputation database is aggregate: individual VPN/proxy/Tor subtypes are not distinguished by the policy." =>
            "База репутации агрегированная: политика не различает отдельные подтипы VPN/прокси/Tor.".into(),
        "Additive regional & network risk score (0-100, capped at 100). Each active factor adds its points; policy decisions follow explicit rules, not score thresholds alone." =>
            "Суммарный индекс риска (0–100, максимум 100). Каждый активный фактор добавляет свои баллы (страна IP, правило блокировки, VPN/хостинг, часовой пояс, локаль); итоговое решение принимается по правилам политики.".into(),
        _ => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_languages_and_toggles() {
        assert_eq!(Lang::parse("ru_RU.UTF-8"), Some(Lang::Ru));
        assert_eq!(Lang::parse("en-US"), Some(Lang::En));
        assert_eq!(Lang::parse("de"), None);
        assert_eq!(Lang::Ru.toggle(), Lang::En);
        assert_eq!(Lang::En.toggle(), Lang::Ru);
    }

    #[test]
    fn translates_status_and_factors() {
        assert_eq!(tr_status(Lang::Ru, "allow"), "ДОСТУП РАЗРЕШЁН");
        assert_eq!(tr_status(Lang::En, "deny"), "DENY");
        assert_eq!(factor_info(Lang::Ru, "blocked_country_match").title, "Совпадение со списком запрещённых стран");
    }
}
