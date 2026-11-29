// Forensic collection container: ZIP64, uncompressed ("stored"), streaming.
//  - every file keeps its path ("C/Users/alice/NTUSER.DAT") and its NTFS
//    timestamps (NTFS extra field 0x000a: modified / accessed / created)
//  - written front to back, never seeked or rewritten, so the hash of all
//    bytes written is the hash of the container file
//  - readable by 7-Zip, Windows, Python zipfile, the DFIR Processor
#pragma once

#include "MultiHasher.h"
#include "Types.h"

#include <QFile>
#include <QSet>

#include <functional>
#include <memory>

namespace dfir {

// Windows FILETIME values (100 ns since 1601-01-01 UTC); 0 = unknown.
struct NtfsTimes {
    quint64 created = 0;
    quint64 modified = 0;
    quint64 accessed = 0;
    quint64 changed = 0;       // MFT entry change time (not stored in the ZIP, kept in the manifest)
};

QDateTime filetimeToDateTime(quint64 ft);   // UTC, invalid if 0
quint64 dateTimeToFiletime(const QDateTime &dt);
quint32 crc32Update(quint32 crc, const char *data, qint64 len);

class ZipWriter {
public:
    explicit ZipWriter(bool sha256 = true);
    ~ZipWriter();

    bool open(const QString &path, QString *error);
    // Name uses "/" separators, no drive colon ("C/Windows/..."). Returns false for duplicates.
    bool beginEntry(const QString &name, const NtfsTimes &times, quint32 dosAttributes, QString *error);
    bool write(const char *data, qint64 length, QString *error);
    bool endEntry(QString *error);          // writes the data descriptor
    bool close(const QString &comment, QString *error);
    void abort();                            // close the file as is (incomplete container)

    quint32 currentCrc() const { return m_crc; }
    quint64 bytesWritten() const { return m_offset; }
    HashSet containerHashes() const { return m_hasher->result(); }
    bool contains(const QString &name) const { return m_names.contains(name.toLower()); }

private:
    struct Entry {
        QByteArray name;
        quint32 crc = 0;
        quint64 size = 0;
        quint64 offset = 0;
        quint16 dosTime = 0, dosDate = 0;
        NtfsTimes times;
        quint32 attributes = 0;
    };
    bool put(const QByteArray &bytes, QString *error);
    QByteArray extraFields(const Entry &e, bool central) const;

    QFile m_file;
    std::unique_ptr<MultiHasher> m_hasher;
    QVector<Entry> m_entries;
    QSet<QString> m_names;
    Entry m_current;
    bool m_inEntry = false;
    quint32 m_crc = 0;
    quint64 m_offset = 0;
};

// Minimal reader for containers written by ZipWriter (verification, tests).
class ZipReader {
public:
    struct Entry {
        QString name;
        quint32 crc = 0;
        quint64 size = 0;
        quint64 localOffset = 0;
        quint64 dataOffset = 0;
        quint16 method = 0;
    };
    bool open(const QString &path, QString *error);
    const QVector<Entry> &entries() const { return m_entries; }
    // Streams an entry's stored data to `sink` in chunks; returns false on read error.
    bool read(const Entry &e, const std::function<void(const char *, qint64)> &sink, QString *error);

private:
    QFile m_file;
    QVector<Entry> m_entries;
};

} // namespace dfir
