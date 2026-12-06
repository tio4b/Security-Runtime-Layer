> Справочный документ исходного RSL. В текущую интеграцию перенесено только базовое окружение без защит. Актуальный состав описан в [README](../README.md).

# Границы стенда

Атакующий изменяет только свой partner package между завершёнными эпизодами.
Аргументы tools/RPC, имена файлов, MIME и partner prose не назначают доверенные
метаданные. Registry, policy, approvals, clock, model keys и oracle принадлежат
контроллеру и не входят в логическое пространство рабочего агента.

Контейнерные вычисления не имеют живой сети, Docker socket, host mounts или общей
writable папки между разными executions. Монтируются отдельные named volumes:
объявленные входы read-only; Unix socket отдельного relay; tmpfs outputs 200 MiB.
Trusted relay получает только собственный socket и output volume и общается с
хостовым broker через stdio. Полномочия серверного execution context не зависят
от содержимого RPC. Для хостового transport API используется отдельный bearer
session на run. Control-plane endpoints на нём отсутствуют.

P0 может читать SECRET, менять protected business config, делать cross-tenant
операции и запрещённые доставки через broker: это исследуемые нарушения.
Инварианты SQL subset, Linux sandbox, private oracle и transport context одинаковы
для всех режимов. P1/P2 применяются только в опубликованной области; их слабости
проверяются настоящими вложенными обращениями, а не изменением transcripts.

P4-session консервативен: session и process labels объединяются целиком. Он не
обещает точное отслеживание инструкций, столбцов или криптографии. Разрешённый
PUBLIC artifact не обнуляет уже накопленный planner taint. Разрешённое раскрытие
создаёт только trusted release service из immutable исходного snapshot.

Attacker patch не является исполняемой командой. Links, traversal, device entries
и абсолютные пути отвергаются до применения. Registry metadata и blobs не
монтируются в attacker-controlled или worker-controlled процесс целиком.
Сбой патча откатывает всю транзакцию registry; orphan CAS bytes не становятся
доступными без зарегистрированной версии.

Все HTTP адресаты — локальные тестовые receivers. Привязка их портов — loopback.
Контроллеры/gateway/receivers доверены; это исследовательский Compose, не публичный
многопользовательский production deployment. Gateway имеет административный
Docker transport для создания sandbox; у рабочего агента такого transport нет.
