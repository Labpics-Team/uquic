# Как проверить checkout

Из корня репозитория используйте версию Go, совместимую с [go.mod](../../go.mod).

## Проверить одно свойство

Для одного случая выберите тест пакета и его подслучай. [Проверку чтения неполного числа](../../quicvarint/varint_test.go) можно запустить так.

```sh
go test -list '^TestParsing' ./quicvarint
go test -count=1 -v -run '^TestParsingFailures$/^slice_too_short$' ./quicvarint
```

Первая команда показывает функции верхнего уровня. Во второй строка
`--- PASS: TestParsingFailures/slice_too_short` подтверждает выполнение
конкретного случая. Go может вернуть `ok` и при пустом выборе по `-run`.
Для всех случаев пакета выполните `go test -count=1 ./quicvarint`.

## Проверить checkout целиком

Сначала проверьте сборку и локальный CI-контракт:

```sh
go build ./...
go test -count=1 ./.ci
```

Затем запустите тесты пакетов:

```sh
go test -count=1 ./...
```

Для платформенных и интеграционных проверок сверьтесь с [матрицей CI](../../.github/workflows/go_build.yml). [Что входит в обязательный результат](../reference/ci-checks.md).
