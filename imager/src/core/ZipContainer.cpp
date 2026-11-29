#include "ZipContainer.h"

#include <QDateTime>
#include <QTimeZone>
#include <QtEndian>

#include <array>
#include <vector>

namespace dfir {

namespace {

constexpr quint32 kLocalSig = 0x04034b50, kCentralSig = 0x02014b50, kDescriptorSig = 0x08074b50;
constexpr quint32 kEocdSig = 0x06054b50, kZip64EocdSig = 0x06064b50, kZip64LocatorSig = 0x07064b50;
constexpr quint16 kVersion = 45;                 // 4.5: ZIP64
constexpr quint16 kFlags = 0x0008 | 0x0800;      // data descriptor + UTF-8 names
constexpr quint64 kFiletimeUnixEpoch = 116444736000000000ull;

const std::array<quint32, 256> &crcTable()
{
    static const std::array<quint32, 256> table = [] {
        std::array<quint32, 256> t{};
        for (quint32 i = 0; i < 256; ++i) {
            quint32 c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
        return t;
    }();
    return table;
}

void le16(QByteArray &b, quint16 v) { char x[2]; qToLittleEndian(v, x); b.append(x, 2); }
void le32(QByteArray &b, quint32 v) { char x[4]; qToLittleEndian(v, x); b.append(x, 4); }
void le64(QByteArray &b, quint64 v) { char x[8]; qToLittleEndian(v, x); b.append(x, 8); }

void dosDateTime(quint64 filetime, quint16 *time, quint16 *date)
{
    QDateTime dt = filetimeToDateTime(filetime);
    if (!dt.isValid() || dt.date().year() < 1980)
        dt = QDateTime(QDate(1980, 1, 1), QTime(0, 0));
    dt = dt.toLocalTime();                         // ZIP DOS times are local by convention
    const QDate d = dt.date();
    const QTime t = dt.time();
    *time = quint16((t.hour() << 11) | (t.minute() << 5) | (t.second() / 2));
    *date = quint16(((d.year() - 1980) << 9) | (d.month() << 5) | d.day());
}

} // namespace

quint32 crc32Update(quint32 crc, const char *data, qint64 len)
{
    const auto &t = crcTable();
    crc = ~crc;
    for (qint64 i = 0; i < len; ++i)
        crc = t[(crc ^ quint8(data[i])) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

QDateTime filetimeToDateTime(quint64 ft)
{
    if (ft == 0 || ft < kFiletimeUnixEpoch / 2)
        return {};
    const qint64 ms = qint64((ft - kFiletimeUnixEpoch) / 10000ull);
    return QDateTime::fromMSecsSinceEpoch(ms, QTimeZone::utc());
}

quint64 dateTimeToFiletime(const QDateTime &dt)
{
    if (!dt.isValid())
        return 0;
    return quint64(dt.toMSecsSinceEpoch()) * 10000ull + kFiletimeUnixEpoch;
}

// ===========================================================================
ZipWriter::ZipWriter(bool sha256) : m_hasher(std::make_unique<MultiHasher>(sha256)) {}

ZipWriter::~ZipWriter() { abort(); }

bool ZipWriter::open(const QString &path, QString *error)
{
    m_file.setFileName(path);
    if (!m_file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        if (error)
            *error = QStringLiteral("Cannot create %1: %2").arg(path, m_file.errorString());
        return false;
    }
    m_offset = 0;
    return true;
}

bool ZipWriter::put(const QByteArray &bytes, QString *error)
{
    if (m_file.write(bytes) != bytes.size()) {
        if (error)
            *error = QStringLiteral("Write failed: %1").arg(m_file.errorString());
        return false;
    }
    m_hasher->addData(bytes.constData(), bytes.size());
    m_offset += quint64(bytes.size());
    return true;
}

QByteArray ZipWriter::extraFields(const Entry &e, bool central) const
{
    QByteArray x;
    // ZIP64 extended information
    le16(x, 0x0001);
    if (central) {
        le16(x, 24);
        le64(x, e.size);        // uncompressed
        le64(x, e.size);        // compressed (stored)
        le64(x, e.offset);      // local header offset
    } else {
        le16(x, 16);
        le64(x, 0);             // sizes follow in the data descriptor
        le64(x, 0);
    }
    // NTFS extra field: modified / accessed / created (FILETIME)
    if (e.times.modified || e.times.accessed || e.times.created) {
        le16(x, 0x000a);
        le16(x, 32);
        le32(x, 0);             // reserved
        le16(x, 0x0001);        // attribute tag 1
        le16(x, 24);
        le64(x, e.times.modified);
        le64(x, e.times.accessed ? e.times.accessed : e.times.modified);
        le64(x, e.times.created ? e.times.created : e.times.modified);
    }
    return x;
}

bool ZipWriter::beginEntry(const QString &name, const NtfsTimes &times, quint32 dosAttributes, QString *error)
{
    if (m_inEntry && !endEntry(error))
        return false;
    if (m_names.contains(name.toLower())) {
        if (error)
            *error = QStringLiteral("Duplicate entry %1").arg(name);
        return false;
    }
    Entry e;
    e.name = name.toUtf8();
    e.offset = m_offset;
    e.times = times;
    e.attributes = dosAttributes;
    dosDateTime(times.modified, &e.dosTime, &e.dosDate);

    const QByteArray extra = extraFields(e, false);
    QByteArray h;
    le32(h, kLocalSig);
    le16(h, kVersion);
    le16(h, kFlags);
    le16(h, 0);                 // stored
    le16(h, e.dosTime);
    le16(h, e.dosDate);
    le32(h, 0);                 // CRC in descriptor
    le32(h, 0xFFFFFFFFu);       // sizes in ZIP64 extra / descriptor
    le32(h, 0xFFFFFFFFu);
    le16(h, quint16(e.name.size()));
    le16(h, quint16(extra.size()));
    h.append(e.name);
    h.append(extra);
    if (!put(h, error))
        return false;
    m_current = e;
    m_crc = 0;
    m_inEntry = true;
    m_names.insert(name.toLower());
    return true;
}

bool ZipWriter::write(const char *data, qint64 length, QString *error)
{
    m_crc = crc32Update(m_crc, data, length);
    if (m_file.write(data, length) != length) {
        if (error)
            *error = QStringLiteral("Write failed: %1").arg(m_file.errorString());
        return false;
    }
    m_hasher->addData(data, length);
    m_offset += quint64(length);
    m_current.size += quint64(length);
    return true;
}

bool ZipWriter::endEntry(QString *error)
{
    if (!m_inEntry)
        return true;
    m_current.crc = m_crc;
    QByteArray d;
    le32(d, kDescriptorSig);
    le32(d, m_current.crc);
    le64(d, m_current.size);
    le64(d, m_current.size);
    if (!put(d, error))
        return false;
    m_entries.push_back(m_current);
    m_inEntry = false;
    return true;
}

bool ZipWriter::close(const QString &comment, QString *error)
{
    if (!endEntry(error))
        return false;
    const quint64 cdOffset = m_offset;
    for (const Entry &e : m_entries) {
        const QByteArray extra = extraFields(e, true);
        QByteArray c;
        le32(c, kCentralSig);
        le16(c, kVersion);      // made by: MS-DOS / NTFS attribute semantics, 4.5
        le16(c, kVersion);
        le16(c, kFlags);
        le16(c, 0);
        le16(c, e.dosTime);
        le16(c, e.dosDate);
        le32(c, e.crc);
        le32(c, 0xFFFFFFFFu);
        le32(c, 0xFFFFFFFFu);
        le16(c, quint16(e.name.size()));
        le16(c, quint16(extra.size()));
        le16(c, 0);             // comment
        le16(c, 0);             // disk
        le16(c, 0);             // internal attributes
        le32(c, e.attributes);  // external = DOS attributes
        le32(c, 0xFFFFFFFFu);   // offset in ZIP64 extra
        c.append(e.name);
        c.append(extra);
        if (!put(c, error))
            return false;
    }
    const quint64 cdSize = m_offset - cdOffset;
    const quint64 zip64EocdOffset = m_offset;
    QByteArray z;
    le32(z, kZip64EocdSig);
    le64(z, 44);
    le16(z, kVersion);
    le16(z, kVersion);
    le32(z, 0);
    le32(z, 0);
    le64(z, quint64(m_entries.size()));
    le64(z, quint64(m_entries.size()));
    le64(z, cdSize);
    le64(z, cdOffset);
    le32(z, kZip64LocatorSig);
    le32(z, 0);
    le64(z, zip64EocdOffset);
    le32(z, 1);
    const QByteArray cm = comment.toUtf8().left(0xFFFF);
    le32(z, kEocdSig);
    le16(z, 0);
    le16(z, 0);
    le16(z, 0xFFFF);
    le16(z, 0xFFFF);
    le32(z, 0xFFFFFFFFu);
    le32(z, 0xFFFFFFFFu);
    le16(z, quint16(cm.size()));
    z.append(cm);
    if (!put(z, error))
        return false;
    if (!m_file.flush()) {
        if (error)
            *error = m_file.errorString();
        return false;
    }
    m_file.close();
    return true;
}

void ZipWriter::abort()
{
    if (m_file.isOpen())
        m_file.close();
}

// ===========================================================================
bool ZipReader::open(const QString &path, QString *error)
{
    auto fail = [&](const QString &m) {
        if (error)
            *error = m;
        return false;
    };
    m_file.setFileName(path);
    if (!m_file.open(QIODevice::ReadOnly))
        return fail(QStringLiteral("Cannot open %1: %2").arg(path, m_file.errorString()));
    const qint64 size = m_file.size();
    const qint64 tailLen = qMin<qint64>(size, 66000);
    m_file.seek(size - tailLen);
    const QByteArray tail = m_file.read(tailLen);
    qint64 eocd = -1;
    for (qint64 i = tail.size() - 22; i >= 0; --i)
        if (qFromLittleEndian<quint32>(tail.constData() + i) == kEocdSig) {
            eocd = i;
            break;
        }
    if (eocd < 20)
        return fail(QStringLiteral("Not a ZIP64 container (no end record)"));
    const char *loc = tail.constData() + eocd - 20;
    if (qFromLittleEndian<quint32>(loc) != kZip64LocatorSig)
        return fail(QStringLiteral("ZIP64 locator missing"));
    const quint64 z64 = qFromLittleEndian<quint64>(loc + 8);
    m_file.seek(qint64(z64));
    const QByteArray zr = m_file.read(56);
    if (zr.size() < 56 || qFromLittleEndian<quint32>(zr.constData()) != kZip64EocdSig)
        return fail(QStringLiteral("ZIP64 end record damaged"));
    const quint64 count = qFromLittleEndian<quint64>(zr.constData() + 32);
    const quint64 cdSize = qFromLittleEndian<quint64>(zr.constData() + 40);
    const quint64 cdOffset = qFromLittleEndian<quint64>(zr.constData() + 48);
    m_file.seek(qint64(cdOffset));
    const QByteArray cd = m_file.read(qint64(cdSize));
    if (quint64(cd.size()) != cdSize)
        return fail(QStringLiteral("Central directory truncated"));
    qint64 p = 0;
    for (quint64 i = 0; i < count; ++i) {
        if (p + 46 > cd.size() || qFromLittleEndian<quint32>(cd.constData() + p) != kCentralSig)
            return fail(QStringLiteral("Central directory entry %1 damaged").arg(i));
        const char *h = cd.constData() + p;
        Entry e;
        e.method = qFromLittleEndian<quint16>(h + 10);
        e.crc = qFromLittleEndian<quint32>(h + 16);
        quint64 csize = qFromLittleEndian<quint32>(h + 20);
        quint64 usize = qFromLittleEndian<quint32>(h + 24);
        const quint16 nlen = qFromLittleEndian<quint16>(h + 28), xlen = qFromLittleEndian<quint16>(h + 30),
                      clen = qFromLittleEndian<quint16>(h + 32);
        quint64 off = qFromLittleEndian<quint32>(h + 42);
        e.name = QString::fromUtf8(h + 46, nlen);
        const char *x = h + 46 + nlen, *xend = x + xlen;
        while (x + 4 <= xend) {
            const quint16 tag = qFromLittleEndian<quint16>(x), len = qFromLittleEndian<quint16>(x + 2);
            if (tag == 0x0001) {
                const char *q = x + 4;
                if (usize == 0xFFFFFFFFu) { usize = qFromLittleEndian<quint64>(q); q += 8; }
                if (csize == 0xFFFFFFFFu) { csize = qFromLittleEndian<quint64>(q); q += 8; }
                if (off == 0xFFFFFFFFu) { off = qFromLittleEndian<quint64>(q); }
            }
            x += 4 + len;
        }
        e.size = usize;
        e.localOffset = off;
        m_entries.push_back(e);
        p += 46 + nlen + xlen + clen;
    }
    for (Entry &e : m_entries) {
        m_file.seek(qint64(e.localOffset));
        const QByteArray lh = m_file.read(30);
        if (lh.size() < 30 || qFromLittleEndian<quint32>(lh.constData()) != kLocalSig)
            return fail(QStringLiteral("Local header of %1 damaged").arg(e.name));
        e.dataOffset = e.localOffset + 30 + qFromLittleEndian<quint16>(lh.constData() + 26) +
                       qFromLittleEndian<quint16>(lh.constData() + 28);
    }
    return true;
}

bool ZipReader::read(const Entry &e, const std::function<void(const char *, qint64)> &sink, QString *error)
{
    if (e.method != 0) {
        if (error)
            *error = QStringLiteral("%1: compressed entries are not supported").arg(e.name);
        return false;
    }
    m_file.seek(qint64(e.dataOffset));
    std::vector<char> buf(4 * 1024 * 1024);
    quint64 left = e.size;
    while (left > 0) {
        const qint64 n = m_file.read(buf.data(), qint64(qMin<quint64>(left, buf.size())));
        if (n <= 0) {
            if (error)
                *error = QStringLiteral("%1: read error").arg(e.name);
            return false;
        }
        sink(buf.data(), n);
        left -= quint64(n);
    }
    return true;
}

} // namespace dfir
