#include "MultiHasher.h"

#include <QFuture>
#include <QtConcurrent/QtConcurrentRun>

#include <vector>

namespace dfir {

struct MultiHasher::Pending {
    std::vector<QFuture<void>> futures;
};

MultiHasher::MultiHasher(bool sha256)
    : m_md5(std::make_unique<QCryptographicHash>(QCryptographicHash::Md5)),
      m_sha1(std::make_unique<QCryptographicHash>(QCryptographicHash::Sha1)),
      m_pending(std::make_shared<Pending>())
{
    if (sha256)
        m_sha256 = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256);
}

void MultiHasher::startAsync(const char *data, qint64 length)
{
    const QByteArrayView view(data, length);
    auto run = [view](QCryptographicHash *h) { h->addData(view); };
    m_pending->futures.clear();
    m_pending->futures.push_back(QtConcurrent::run(run, m_md5.get()));
    m_pending->futures.push_back(QtConcurrent::run(run, m_sha1.get()));
    if (m_sha256)
        m_pending->futures.push_back(QtConcurrent::run(run, m_sha256.get()));
}

void MultiHasher::waitAsync()
{
    for (auto &f : m_pending->futures)
        f.waitForFinished();
    m_pending->futures.clear();
}

void MultiHasher::addData(const char *data, qint64 length)
{
    startAsync(data, length);
    waitAsync();
}

HashSet MultiHasher::result() const
{
    HashSet h;
    h.md5 = QString::fromLatin1(m_md5->result().toHex());
    h.sha1 = QString::fromLatin1(m_sha1->result().toHex());
    if (m_sha256)
        h.sha256 = QString::fromLatin1(m_sha256->result().toHex());
    return h;
}

} // namespace dfir
