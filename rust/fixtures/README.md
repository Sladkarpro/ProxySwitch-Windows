# Фикстуры

Адреса — только из документационных сетей 192.0.2.0/24 и 203.0.113.0/24, SID — заглушка. Паролей и блобов DPAPI здесь нет: тесты создают их во время прогона. `.gitattributes` хранит байты как есть, чтобы BOM и CRLF из PowerShell 5.1 доходили до тестов.

| Файл | Происхождение |
|---|---|
| `settings-ps51.json` | `Get-DefaultSettings` из `Settings.ps1` с `proxyHost=192.0.2.10`, запись `ConvertTo-Json \| Set-Content -Encoding UTF8` в Windows PowerShell 5.1 (UTF-8 с BOM, CRLF). `proxyPassword` пустой. |
| `settings-partial.json` | Вручную: только `proxyHost` и `proxyPort`, порт строкой, как его сохраняет диалог настроек (`Settings.ps1:133`). Без BOM. |
| `engine-normal-http.json`, `engine-normal-socks.json`, `engine-payment-http.json`, `engine-payment-socks.json` | `New-EngineConfig` из `ProxySwitch.ps1`, извлечённая через AST, после `Apply-Settings`. `$Private='C:\fixture'`, выход `Wi-Fi`, узел Happ `203.0.113.10:443`, для SOCKS `proxyUser=fixture-user`, пароль пуст. `ConvertTo-Json -Depth 15`. 25.11.2026 все четыре файла (без BOM) прошли `sing-box 1.14.4 check -c stdin` с кодом 0. 26.11.2026 вручную добавлено правило `{"ip_is_private": true, "action": "reject"}` после `::/0`: прокси отвергает локальные адреса (`client_connect_invalid_ip`). |
| `recovery.jsonl` | Вручную в формате `Write-RecoveryEvent` (`ProxySwitch.ps1:784-797`): порядок ключей, `ToString('o')` и CRLF взяты из вывода PowerShell 5.1. Есть событие 01.11.2026 (старше 7 дней от 20.11.2026), обрезанная строка и неизвестное событие `future-event`. |
| `precheck-ok.json`, `precheck-bad.json` | Вручную: только объект `N3` с узлом 203.0.113.10:443, транспорт `TCP` и непригодный `UDP`. |

`journal-events.tsv` сохраняет порядок имён событий и подписи, которые видны в журнале. Имена и подписи существующих событий перенесены из прежней реализации, к ним добавлена запись Rust о готовности защиты.
