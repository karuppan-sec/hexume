// MD5 + SHA-1 (+ optional SHA-256) computed in parallel over the same stream.
#pragma once

#include "Types.h"

#include <QCryptographicHash>

#include <memory>
#include <type_traits>

namespace dfir {

class MultiHasher {
public:
    explicit MultiHasher(bool sha256);

    // Hashes the block with each algorithm on its own pooled thread and
    // returns once all have consumed it.
    void addData(const char *data, qint64 length);

    // Same, but runs `alongside` (e.g. the image writer) on the calling thread
    // while the hashes run in the pool. Returns alongside()'s result.
    template <typename F>
    auto addDataWhile(const char *data, qint64 length, F &&alongside) -> decltype(alongside());

    HashSet result() const;
    static QByteArray fromHex(const QString &hex) { return QByteArray::fromHex(hex.toLatin1()); }

private:
    void startAsync(const char *data, qint64 length);
    void waitAsync();

    std::unique_ptr<QCryptographicHash> m_md5;
    std::unique_ptr<QCryptographicHash> m_sha1;
    std::unique_ptr<QCryptographicHash> m_sha256;
    struct Pending;
    std::shared_ptr<Pending> m_pending;
};

template <typename F>
auto MultiHasher::addDataWhile(const char *data, qint64 length, F &&alongside) -> decltype(alongside())
{
    startAsync(data, length);
    if constexpr (std::is_void_v<decltype(alongside())>) {
        alongside();
        waitAsync();
    } else {
        auto r = alongside();
        waitAsync();
        return r;
    }
}

} // namespace dfir
