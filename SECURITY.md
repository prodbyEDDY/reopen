# Безопасность / Security

**Русский** · [English](#english)

## Русский

Reopen работает со службой Windows и сетевым драйвером, поэтому к безопасности мы относимся серьёзно.

**Как сообщить об уязвимости:** не создавайте открытый issue. Воспользуйтесь [приватным отчётом GitHub](https://github.com/prodbyEDDY/reopen/security/advisories/new) (вкладка *Security* → *Report a vulnerability*). Опишите проблему, шаги для воспроизведения и версию Reopen. Мы ответим как можно скорее и сообщим, когда исправление выйдет.

Поддерживается только последняя версия со [страницы релизов](https://github.com/prodbyEDDY/reopen/releases/latest).

Особенно интересны: повышение привилегий через именованный канал `\\.\pipe\reopen`, выполнение произвольных команд службой, утечка VPN-секретов в логи или диагностику, подмена каталогов и обновлений.

## English

Reopen runs a Windows service and a network driver, so we take security seriously.

**How to report a vulnerability:** please don't open a public issue. Use [GitHub private reporting](https://github.com/prodbyEDDY/reopen/security/advisories/new) (*Security* tab → *Report a vulnerability*). Include a description, reproduction steps and the Reopen version. We'll reply as soon as possible and let you know when a fix is released.

Only the latest version from the [releases page](https://github.com/prodbyEDDY/reopen/releases/latest) is supported.

Of particular interest: privilege escalation via the `\\.\pipe\reopen` named pipe, arbitrary command execution by the service, VPN secrets leaking into logs or diagnostics, and tampering with catalogs or updates.
