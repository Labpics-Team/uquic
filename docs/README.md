# Документация uQUIC

## Обучение

- [Первый профиль без внешней сети](tutorial/first-profile.md) — короткий путь от
  checkout до работающего `QUICSpec`.

## Практические инструкции

- [Проверить checkout](how-to/verify-checkout.md).
- [Обновить сохранённый браузерный эталон](how-to/update-browser-profile.md).
- [Запустить локальный стенд метрик](../metrics/dashboards/README.md).
- [Сообщить об уязвимости](../SECURITY.md).

## Справка

- [Контракт выбора браузерного профиля](reference/browser-profile.md).
- [Проверки CI и условия успеха](reference/ci-checks.md).
- [HTTP/3 transport](../http3/README.md).
- [Внутренний двусвязный список](../internal/utils/linkedlist/README.md).
- [Происхождение upstream-версии](../Changelog.md).

## Объяснения

- [Что доказывает сохранённый browser evidence](explanation/browser-evidence.md).
- [Какую версию получает приложение](explanation/integration-boundary.md).
- [Границы гарантий](explanation/guarantees.md).

Старый смешанный документ `docs/ametyst-integration.md` сохранён только как
redirect к этим страницам, чтобы существующие ссылки не становились битым путём.
