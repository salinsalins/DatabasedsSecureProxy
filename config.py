# Версия прокси-сервера
PROXY_VERSION = "1.16.0"

# Конфигурация прокси-сервера, таймаутов, API управления и уведомлений Tango
PROXY_HOST = "0.0.0.0"
#PROXY_HOST = "::"
PROXY_PORT = 10001

# Локальный HTTP API для внешнего управления и чтения статистики
CONTROL_ENABLED = True
CONTROL_HOST = "127.0.0.1"
#CONTROL_HOST = "::1"
CONTROL_PORT = 10003

DB1_HOST = "127.0.0.1"
DB1_PORT = 10000

DB2_ENABLED = False
DB2_HOST = "127.0.0.1"
DB2_PORT = 10002

T1_FAILOVER_TIMEOUT = 1.0
DB1_MAX_TIMEOUT = 3.0
DB2_MAX_TIMEOUT = 3.0
RECONNECT_TIMEOUT = 5.0

# Настройки сбора статистики времени ответа (скользящее окно последних N замеров на сервер)
STATS_WINDOW_SIZE = 1000

# Настройки уведомлений в Tango: прокси вызывает команду UpgradeStatus у Device Server
TANGO_NOTIFY_ENABLED = False
TANGO_DEVICE_NAME = "sys/dual_proxy/1"
TANGO_CMD_UPGRADE_STATUS = "UpgradeStatus"
TANGO_SYNC_INTERVAL = 10.0

# Локальный статусный файл в RAM-диске (оставьте None, чтобы отключить)
STATUS_FILE_PATH = "/dev/shm/tango_dual_proxy_status.json"

# Настройки журнала синхронизации при падении DB1 или DB2
SYNC_JOURNAL_DIR = "/var/tmp/tango_dual_proxy_journal"
SYNC_JOURNAL_MAX_BYTES = 50 * 1024 * 1024  # 50 МБ на каждый файл журнала

# Команды DataBaseds и служебные операции CORBA, которые ТОЛЬКО читают данные
READ_ONLY_DB_COMMANDS = frozenset({
    "_is_a",
    "_non_existent",
    "_interface",
    "_get_name",
    "_get_adm_name",
    "info",
    "ping",
    "command_query",
    "command_list_query",
    "get_attribute_config_5",
    "DbImportDevice",
    "DbImportEvent",
    "DbGetDeviceInfo",
    "DbGetDeviceList",
    "DbGetDeviceWideList",
    "DbGetDeviceDomainList",
    "DbGetDeviceFamilyList",
    "DbGetDeviceMemberList",
    "DbGetDeviceExportedList",
    "DbGetDeviceServerClassList",
    "DbGetDeviceProperty",
    "DbGetDevicePropertyList",
    "DbGetDevicePropertyHist",
    "DbGetDeviceAttributeProperty",
    "DbGetDeviceAttributeProperty2",
    "DbGetDeviceAttributePropertyHist",
    "DbGetDeviceAttributeList",
    "DbGetDevicePipeProperty",
    "DbGetDevicePipePropertyHist",
    "DbGetDevicePipeList",
    "DbGetClassList",
    "DbGetClassProperty",
    "DbGetClassPropertyList",
    "DbGetClassPropertyHist",
    "DbGetClassAttributeProperty",
    "DbGetClassAttributeProperty2",
    "DbGetClassAttributePropertyHist",
    "DbGetClassAttributeList",
    "DbGetClassPipeProperty",
    "DbGetClassPipePropertyHist",
    "DbGetClassPipeList",
    "DbGetClassForDevice",
    "DbGetClassInheritanceForDevice",
    "DbGetProperty",
    "DbGetPropertyList",
    "DbGetPropertyHist",
    "DbGetObjectList",
    "DbGetServerList",
    "DbGetServerNameList",
    "DbGetInstanceNameList",
    "DbGetServerInfo",
    "DbGetHostList",
    "DbGetHostServerList",
    "DbGetHostServersInfo",
    "DbGetAttributeAlias",
    "DbGetAttributeAlias2",
    "DbGetAttributeAliasList",
    "DbGetDeviceAlias",
    "DbGetDeviceAliasList",
    "DbGetAliasDevice",
    "DbGetAliasAttribute",
    "DbGetCSDbServerList",
    "DbGetDataForServerCache",
    "DbInfo",
    "State",
    "Status",
})

GIOP_MSG_TYPES = {
    0: "Request",
    1: "Reply",
    2: "CancelRequest",
    3: "LocateRequest",
    4: "LocateReply",
    5: "CloseConnection",
    6: "MessageError",
    7: "Fragment",
}
