#include "SourceDevice.h"

#include <QFile>

#include <cstdlib>
#include <cstring>
#include <utility>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  include <windows.h>
#  include <winioctl.h>
#  include <malloc.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <linux/fs.h>
#  include <sys/ioctl.h>
#  include <sys/stat.h>
#  include <unistd.h>
#endif

namespace dfir {

// ---------------------------------------------------------------------------
AlignedBuffer::AlignedBuffer(size_t size, size_t alignment) : m_size(size)
{
#ifdef _WIN32
    m_data = static_cast<char *>(_aligned_malloc(size, alignment));
#else
    void *p = nullptr;
    if (posix_memalign(&p, alignment, size) == 0)
        m_data = static_cast<char *>(p);
#endif
    if (!m_data)
        m_size = 0;
}

static void freeAligned(char *p)
{
#ifdef _WIN32
    _aligned_free(p);
#else
    std::free(p);
#endif
}

AlignedBuffer::~AlignedBuffer() { freeAligned(m_data); }

AlignedBuffer::AlignedBuffer(AlignedBuffer &&o) noexcept
    : m_data(std::exchange(o.m_data, nullptr)), m_size(std::exchange(o.m_size, 0)) {}

AlignedBuffer &AlignedBuffer::operator=(AlignedBuffer &&o) noexcept
{
    if (this != &o) {
        freeAligned(m_data);
        m_data = std::exchange(o.m_data, nullptr);
        m_size = std::exchange(o.m_size, 0);
    }
    return *this;
}

// ---------------------------------------------------------------------------
SourceDevice::~SourceDevice() { close(); }

#ifdef _WIN32

bool SourceDevice::open(const QString &path, bool isImageFile, bool /*setKernelReadOnly*/, QString *error)
{
    close();
    DWORD flags = FILE_FLAG_SEQUENTIAL_SCAN;
    if (!isImageFile)
        flags |= FILE_FLAG_NO_BUFFERING;   // read the media, not the cache
    // GENERIC_READ only: the handle can never be used to write to the source.
    HANDLE h = CreateFileW(reinterpret_cast<LPCWSTR>(path.utf16()), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (error)
            *error = QStringLiteral("Cannot open %1: %2").arg(path, osErrorString(int(GetLastError())));
        return false;
    }
    m_handle = h;

    if (isImageFile) {
        LARGE_INTEGER sz{};
        if (GetFileSizeEx(h, &sz))
            m_size = static_cast<quint64>(sz.QuadPart);
    } else {
        GET_LENGTH_INFORMATION len{};
        DWORD returned = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &len, sizeof(len), &returned, nullptr))
            m_size = static_cast<quint64>(len.Length.QuadPart);
    }
    if (m_size == 0) {
        if (error)
            *error = QStringLiteral("Could not determine the size of %1").arg(path);
        close();
        return false;
    }
    return true;
}

void SourceDevice::close()
{
    if (m_handle) {
        CloseHandle(static_cast<HANDLE>(m_handle));
        m_handle = nullptr;
    }
    m_size = 0;
}

bool SourceDevice::isOpen() const { return m_handle != nullptr; }

qint64 SourceDevice::readAt(quint64 offset, char *buffer, quint32 length, int *osError)
{
    OVERLAPPED ov{};
    ov.Offset = static_cast<DWORD>(offset & 0xFFFFFFFFull);
    ov.OffsetHigh = static_cast<DWORD>(offset >> 32);
    DWORD read = 0;
    if (!ReadFile(static_cast<HANDLE>(m_handle), buffer, length, &read, &ov)) {
        const DWORD err = GetLastError();
        if (err == ERROR_HANDLE_EOF)
            return 0;
        if (osError)
            *osError = int(err);
        return -1;
    }
    return qint64(read);
}

QString SourceDevice::osErrorString(int code)
{
    wchar_t *msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, DWORD(code), 0, reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    QString s = msg ? QString::fromWCharArray(msg).trimmed() : QStringLiteral("Unknown error");
    LocalFree(msg);
    return QStringLiteral("%1 (Win32 error %2)").arg(s).arg(code);
}

#else // Linux / POSIX

bool SourceDevice::open(const QString &path, bool isImageFile, bool setKernelReadOnly, QString *error)
{
    close();
    const QByteArray p = QFile::encodeName(path);
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_LARGEFILE
    flags |= O_LARGEFILE;
#endif
    int fd = -1;
    if (!isImageFile) {
        fd = ::open(p.constData(), flags | O_DIRECT);   // bypass page cache
        if (fd < 0 && errno == EINVAL)
            fd = ::open(p.constData(), flags);
    } else {
        fd = ::open(p.constData(), flags);
    }
    if (fd < 0) {
        if (error)
            *error = QStringLiteral("Cannot open %1: %2").arg(path, osErrorString(errno));
        return false;
    }
    m_fd = fd;

    struct stat st{};
    fstat(fd, &st);
    if (S_ISBLK(st.st_mode)) {
        unsigned long long sz = 0;
        if (ioctl(fd, BLKGETSIZE64, &sz) == 0)
            m_size = sz;
        if (setKernelReadOnly) {
            int ro = 1;
            m_kernelRoSet = ioctl(fd, BLKROSET, &ro) == 0;
        }
    } else {
        m_size = static_cast<quint64>(st.st_size);
    }
    if (m_size == 0) {
        if (error)
            *error = QStringLiteral("Could not determine the size of %1").arg(path);
        close();
        return false;
    }
    return true;
}

void SourceDevice::close()
{
    if (m_fd >= 0) {
        ::close(m_fd);
        m_fd = -1;
    }
    m_size = 0;
}

bool SourceDevice::isOpen() const { return m_fd >= 0; }

qint64 SourceDevice::readAt(quint64 offset, char *buffer, quint32 length, int *osError)
{
    size_t done = 0;
    while (done < length) {
        const ssize_t r = ::pread(m_fd, buffer + done, length - done, off_t(offset + done));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            if (osError)
                *osError = errno;
            return done ? qint64(done) : -1;
        }
        if (r == 0)
            break;
        done += size_t(r);
    }
    return qint64(done);
}

QString SourceDevice::osErrorString(int code)
{
    return QStringLiteral("%1 (errno %2)").arg(QString::fromLocal8Bit(std::strerror(code))).arg(code);
}

#endif

} // namespace dfir
