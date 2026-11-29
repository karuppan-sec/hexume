#include "DeviceEnumerator.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMap>
#include <QMultiMap>
#include <QStorageInfo>
#include <QTextStream>

#include <map>

#ifdef Q_OS_WIN
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <winioctl.h>
#else
#  include <sys/stat.h>
#  include <sys/sysmacros.h>
#  include <unistd.h>
#endif

namespace dfir {

QString describeBus(int busType);

DeviceInfo DeviceEnumerator::describeImageFile(const QString &filePath)
{
    QFileInfo fi(filePath);
    DeviceInfo d;
    d.path = QDir::toNativeSeparators(fi.absoluteFilePath());
    d.displayName = fi.fileName();
    d.model = QStringLiteral("Image file");
    d.busType = QStringLiteral("File");
    d.sizeBytes = static_cast<quint64>(fi.size());
    d.isImageFile = true;
    return d;
}

quint64 DeviceEnumerator::freeSpace(const QString &path)
{
    QStorageInfo si(path);
    return si.isValid() ? static_cast<quint64>(si.bytesAvailable()) : 0;
}

// ===========================================================================
//  Windows
// ===========================================================================
#ifdef Q_OS_WIN

namespace {

struct Handle {
    HANDLE h = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE x) : h(x) {}
    ~Handle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    bool ok() const { return h != INVALID_HANDLE_VALUE; }
};

QString fieldAt(const BYTE *base, DWORD offset, DWORD total)
{
    if (offset == 0 || offset >= total)
        return {};
    const char *p = reinterpret_cast<const char *>(base + offset);
    const size_t maxLen = total - offset;
    size_t len = 0;
    while (len < maxLen && p[len] != '\0')
        ++len;
    return cleanDeviceString(QString::fromLatin1(p, static_cast<int>(len)));
}

// Disk numbers backing a volume such as "C:" (spanned volumes -> several).
QVector<int> diskNumbersForVolume(const QString &volumeDevice /* \\.\C: */)
{
    QVector<int> result;
    Handle h(CreateFileW(reinterpret_cast<LPCWSTR>(volumeDevice.utf16()), 0,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!h.ok())
        return result;
    alignas(8) BYTE buf[sizeof(VOLUME_DISK_EXTENTS) + 16 * sizeof(DISK_EXTENT)];
    DWORD returned = 0;
    if (DeviceIoControl(h.h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, buf, sizeof(buf),
                        &returned, nullptr)) {
        auto *ext = reinterpret_cast<VOLUME_DISK_EXTENTS *>(buf);
        for (DWORD i = 0; i < ext->NumberOfDiskExtents; ++i)
            result.push_back(static_cast<int>(ext->Extents[i].DiskNumber));
    }
    return result;
}

std::map<int, QStringList> volumesByDisk()
{
    std::map<int, QStringList> map;
    const DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i)))
            continue;
        const QString letter = QStringLiteral("%1:").arg(QChar('A' + i));
        for (int disk : diskNumbersForVolume(QStringLiteral("\\\\.\\") + letter))
            map[disk].push_back(letter);
    }
    return map;
}

int systemDiskNumber()
{
    wchar_t sysDir[MAX_PATH] = {};
    if (GetSystemDirectoryW(sysDir, MAX_PATH) < 2)
        return -1;
    const QString letter = QString::fromWCharArray(sysDir, 2); // "C:"
    const auto disks = diskNumbersForVolume(QStringLiteral("\\\\.\\") + letter);
    return disks.isEmpty() ? -1 : disks.first();
}

bool queryDisk(int number, DeviceInfo &d)
{
    const QString path = QStringLiteral("\\\\.\\PhysicalDrive%1").arg(number);
    // Access 0 = metadata queries only; works without administrator rights.
    Handle h(CreateFileW(reinterpret_cast<LPCWSTR>(path.utf16()), 0,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    if (!h.ok())
        return false;

    d.path = path;
    d.displayName = QStringLiteral("PhysicalDrive%1").arg(number);
    d.diskNumber = number;

    // --- Vendor / model / serial / bus -----------------------------------
    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    alignas(8) BYTE buf[4096] = {};
    DWORD returned = 0;
    if (DeviceIoControl(h.h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf),
                        &returned, nullptr) && returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        auto *desc = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR *>(buf);
        d.vendor = fieldAt(buf, desc->VendorIdOffset, returned);
        d.model = fieldAt(buf, desc->ProductIdOffset, returned);
        d.firmware = fieldAt(buf, desc->ProductRevisionOffset, returned);
        d.serial = fieldAt(buf, desc->SerialNumberOffset, returned);
        d.removable = desc->RemovableMedia != FALSE;
        d.busType = describeBus(static_cast<int>(desc->BusType));
    }

    // --- Sector sizes -----------------------------------------------------
    STORAGE_PROPERTY_QUERY aq{};
    aq.PropertyId = StorageAccessAlignmentProperty;
    aq.QueryType = PropertyStandardQuery;
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR align{};
    if (DeviceIoControl(h.h, IOCTL_STORAGE_QUERY_PROPERTY, &aq, sizeof(aq), &align, sizeof(align),
                        &returned, nullptr) && returned >= sizeof(align)) {
        d.logicalSectorSize = align.BytesPerLogicalSector;
        d.physicalSectorSize = align.BytesPerPhysicalSector;
    }

    // --- Size -------------------------------------------------------------
    alignas(8) BYTE geo[sizeof(DISK_GEOMETRY_EX) + 256] = {};
    if (DeviceIoControl(h.h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, geo, sizeof(geo),
                        &returned, nullptr)) {
        auto *g = reinterpret_cast<DISK_GEOMETRY_EX *>(geo);
        d.sizeBytes = static_cast<quint64>(g->DiskSize.QuadPart);
        if (d.logicalSectorSize == 0 || d.logicalSectorSize == 512)
            d.logicalSectorSize = g->Geometry.BytesPerSector ? g->Geometry.BytesPerSector : 512;
    }
    if (d.logicalSectorSize == 0)
        d.logicalSectorSize = 512;
    if (d.physicalSectorSize == 0)
        d.physicalSectorSize = d.logicalSectorSize;
    return true;
}

} // namespace

QVector<DeviceInfo> DeviceEnumerator::enumerate()
{
    QVector<DeviceInfo> out;
    const auto vols = volumesByDisk();
    const int sysDisk = systemDiskNumber();
    int misses = 0;
    for (int n = 0; n < 128 && misses < 16; ++n) {
        DeviceInfo d;
        if (!queryDisk(n, d)) {
            ++misses;
            continue;
        }
        misses = 0;
        auto it = vols.find(n);
        if (it != vols.end())
            d.volumes = it->second;
        d.isSystemDisk = (n == sysDisk);
        out.push_back(d);
    }
    return out;
}

std::optional<DeviceInfo> DeviceEnumerator::diskForPath(const QString &path,
                                                        const QVector<DeviceInfo> &disks)
{
    const QString native = QDir::toNativeSeparators(QFileInfo(path).absoluteFilePath());
    wchar_t volPath[MAX_PATH] = {};
    if (!GetVolumePathNameW(reinterpret_cast<LPCWSTR>(native.utf16()), volPath, MAX_PATH))
        return std::nullopt;
    QString vol = QString::fromWCharArray(volPath);      // "D:\"
    if (vol.size() < 2 || vol[1] != QLatin1Char(':'))
        return std::nullopt;                              // UNC / mount point: unknown
    const auto numbers = diskNumbersForVolume(QStringLiteral("\\\\.\\") + vol.left(2));
    if (numbers.isEmpty())
        return std::nullopt;
    for (const auto &d : disks)
        if (d.diskNumber == numbers.first())
            return d;
    return std::nullopt;
}

bool DeviceEnumerator::isElevated()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    const bool ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

QString describeBus(int busType)
{
    switch (busType) {
    case 0x01: return QStringLiteral("SCSI");
    case 0x02: return QStringLiteral("ATAPI");
    case 0x03: return QStringLiteral("ATA");
    case 0x04: return QStringLiteral("IEEE 1394");
    case 0x05: return QStringLiteral("SSA");
    case 0x06: return QStringLiteral("Fibre Channel");
    case 0x07: return QStringLiteral("USB");
    case 0x08: return QStringLiteral("RAID");
    case 0x09: return QStringLiteral("iSCSI");
    case 0x0A: return QStringLiteral("SAS");
    case 0x0B: return QStringLiteral("SATA");
    case 0x0C: return QStringLiteral("SD");
    case 0x0D: return QStringLiteral("MMC");
    case 0x0E: return QStringLiteral("Virtual");
    case 0x0F: return QStringLiteral("File-backed virtual");
    case 0x10: return QStringLiteral("Storage Spaces");
    case 0x11: return QStringLiteral("NVMe");
    case 0x12: return QStringLiteral("SCM");
    case 0x13: return QStringLiteral("UFS");
    default:   return QStringLiteral("Unknown");
    }
}

// ===========================================================================
//  Linux
// ===========================================================================
#else

namespace {

QString readSys(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(f.readAll()).trimmed();
}

// Key/value pairs from the udev database entry for a block device ("E:KEY=VALUE").
QMap<QString, QString> udevProps(const QString &majMin)
{
    QMap<QString, QString> props;
    QFile f(QStringLiteral("/run/udev/data/b") + majMin);
    if (!f.open(QIODevice::ReadOnly))
        return props;
    QTextStream ts(&f);
    while (!ts.atEnd()) {
        const QString line = ts.readLine();
        if (!line.startsWith(QLatin1String("E:")))
            continue;
        const int eq = line.indexOf(QLatin1Char('='));
        if (eq > 2)
            props.insert(line.mid(2, eq - 2), line.mid(eq + 1));
    }
    return props;
}

// /proc/self/mounts : device -> mount point
QMultiMap<QString, QString> mounts()
{
    QMultiMap<QString, QString> m;
    QFile f(QStringLiteral("/proc/self/mounts"));
    if (!f.open(QIODevice::ReadOnly))
        return m;
    const auto lines = QString::fromUtf8(f.readAll()).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const auto &line : lines) {
        const auto parts = line.split(QLatin1Char(' '));
        if (parts.size() >= 2 && parts[0].startsWith(QLatin1String("/dev/"))) {
            QString mp = parts[1];
            mp.replace(QLatin1String("\\040"), QLatin1String(" "));
            m.insert(parts[0].mid(5), mp);
        }
    }
    return m;
}

// Resolve a dev_t to the top-level disk name (sda for sda1, follows dm slaves).
QString diskNameForDevNum(dev_t dev, int depth = 0)
{
    if (depth > 8)
        return {};
    const QString link = QStringLiteral("/sys/dev/block/%1:%2").arg(major(dev)).arg(minor(dev));
    const QString real = QFileInfo(link).canonicalFilePath();
    if (real.isEmpty())
        return {};
    QFileInfo fi(real);
    if (QFile::exists(real + QStringLiteral("/partition")))
        return QFileInfo(fi.path()).fileName();        // parent directory = whole disk
    QDir slaves(real + QStringLiteral("/slaves"));
    const auto entries = slaves.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    if (!entries.isEmpty()) {                            // dm-crypt / LVM -> first slave
        const QString devStr = readSys(real + QStringLiteral("/slaves/") + entries.first() + QStringLiteral("/dev"));
        const auto mm = devStr.split(QLatin1Char(':'));
        if (mm.size() == 2)
            return diskNameForDevNum(makedev(mm[0].toUInt(), mm[1].toUInt()), depth + 1);
    }
    return fi.fileName();
}

} // namespace

QVector<DeviceInfo> DeviceEnumerator::enumerate()
{
    QVector<DeviceInfo> out;
    const auto mountMap = mounts();

    QString sysDisk;
    struct stat st{};
    if (stat("/", &st) == 0)
        sysDisk = diskNameForDevNum(st.st_dev);

    QDir block(QStringLiteral("/sys/block"));
    const auto names = block.entryList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::System, QDir::Name);
    for (const QString &name : names) {
        if (name.startsWith(QLatin1String("ram")) || name.startsWith(QLatin1String("zram"))
            || name.startsWith(QLatin1String("dm-")) || name.startsWith(QLatin1String("md"))
            || name.startsWith(QLatin1String("sr")) || name.startsWith(QLatin1String("fd")))
            continue;
        const QString base = QStringLiteral("/sys/block/") + name;
        const quint64 sectors512 = readSys(base + QStringLiteral("/size")).toULongLong();
        if (sectors512 == 0)
            continue;                                     // empty loop / card reader slot

        DeviceInfo d;
        d.path = QStringLiteral("/dev/") + name;
        d.displayName = name;
        d.sizeBytes = sectors512 * 512ull;
        d.logicalSectorSize = readSys(base + QStringLiteral("/queue/logical_block_size")).toUInt();
        d.physicalSectorSize = readSys(base + QStringLiteral("/queue/physical_block_size")).toUInt();
        if (!d.logicalSectorSize) d.logicalSectorSize = 512;
        if (!d.physicalSectorSize) d.physicalSectorSize = d.logicalSectorSize;
        d.removable = readSys(base + QStringLiteral("/removable")) == QLatin1String("1");
        d.kernelReadOnly = readSys(base + QStringLiteral("/ro")) == QLatin1String("1");
        d.vendor = readSys(base + QStringLiteral("/device/vendor"));
        d.model = readSys(base + QStringLiteral("/device/model"));
        d.serial = cleanDeviceString(readSys(base + QStringLiteral("/device/serial")));
        d.firmware = readSys(base + QStringLiteral("/device/rev"));
        if (d.firmware.isEmpty())
            d.firmware = readSys(base + QStringLiteral("/device/firmware_rev"));

        const auto props = udevProps(readSys(base + QStringLiteral("/dev")));
        if (d.serial.isEmpty())
            d.serial = cleanDeviceString(props.value(QStringLiteral("ID_SERIAL_SHORT")));
        if (d.model.isEmpty())
            d.model = props.value(QStringLiteral("ID_MODEL")).replace(QLatin1Char('_'), QLatin1Char(' '));
        const QString bus = props.value(QStringLiteral("ID_BUS"));
        if (name.startsWith(QLatin1String("nvme")))          d.busType = QStringLiteral("NVMe");
        else if (name.startsWith(QLatin1String("mmcblk")))   d.busType = QStringLiteral("MMC/SD");
        else if (name.startsWith(QLatin1String("loop")))     d.busType = QStringLiteral("Loop");
        else if (bus == QLatin1String("usb"))                d.busType = QStringLiteral("USB");
        else if (bus == QLatin1String("ata"))                d.busType = QStringLiteral("ATA/SATA");
        else if (!bus.isEmpty())                             d.busType = bus.toUpper();
        else                                                 d.busType = QStringLiteral("Unknown");
        if (name.startsWith(QLatin1String("loop")))
            d.model = QStringLiteral("Loop device: ") + readSys(base + QStringLiteral("/loop/backing_file"));

        // Partitions and their mount points.
        QDir dev(base);
        for (const QString &part : dev.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
            if (!part.startsWith(name))
                continue;
            QString v = part;
            const auto mps = mountMap.values(part);
            if (!mps.isEmpty())
                v += QStringLiteral(" -> ") + mps.join(QStringLiteral(", "));
            d.volumes << v;
        }
        for (const auto &mp : mountMap.values(name))
            d.volumes << name + QStringLiteral(" -> ") + mp;

        d.isSystemDisk = (name == sysDisk);
        out.push_back(d);
    }
    return out;
}

std::optional<DeviceInfo> DeviceEnumerator::diskForPath(const QString &path,
                                                        const QVector<DeviceInfo> &disks)
{
    struct stat st{};
    if (stat(QFile::encodeName(QFileInfo(path).absoluteFilePath()).constData(), &st) != 0)
        return std::nullopt;
    const QString name = diskNameForDevNum(st.st_dev);
    for (const auto &d : disks)
        if (d.displayName == name)
            return d;
    return std::nullopt;
}

bool DeviceEnumerator::isElevated()
{
    return geteuid() == 0;
}

#endif

} // namespace dfir
