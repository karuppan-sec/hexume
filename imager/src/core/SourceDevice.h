// Read-only, sector-aligned access to a physical disk or image file.
#pragma once

#include <QString>

#include <cstddef>
#include <cstdint>

namespace dfir {

// Page-aligned heap buffer (required for unbuffered / O_DIRECT reads).
class AlignedBuffer {
public:
    explicit AlignedBuffer(size_t size, size_t alignment = 4096);
    ~AlignedBuffer();
    AlignedBuffer(const AlignedBuffer &) = delete;
    AlignedBuffer &operator=(const AlignedBuffer &) = delete;
    AlignedBuffer(AlignedBuffer &&other) noexcept;
    AlignedBuffer &operator=(AlignedBuffer &&other) noexcept;

    char *data() { return m_data; }
    const char *data() const { return m_data; }
    size_t size() const { return m_size; }

private:
    char *m_data = nullptr;
    size_t m_size = 0;
};

class SourceDevice {
public:
    SourceDevice() = default;
    ~SourceDevice();
    SourceDevice(const SourceDevice &) = delete;
    SourceDevice &operator=(const SourceDevice &) = delete;

    // Opens strictly read-only. `isImageFile` disables unbuffered I/O.
    // `setKernelReadOnly` (Linux only) issues BLKROSET on the block device.
    bool open(const QString &path, bool isImageFile, bool setKernelReadOnly, QString *error);
    void close();
    bool isOpen() const;

    quint64 size() const { return m_size; }
    bool kernelReadOnlySet() const { return m_kernelRoSet; }

    // Reads `length` bytes at `offset` into `buffer`. Returns bytes read, or -1
    // on error with the OS error code in `osError`. For devices, offset and
    // length must be multiples of the logical sector size.
    qint64 readAt(quint64 offset, char *buffer, quint32 length, int *osError);

    static QString osErrorString(int code);

private:
#ifdef _WIN32
    void *m_handle = nullptr; // HANDLE
#else
    int m_fd = -1;
#endif
    quint64 m_size = 0;
    bool m_kernelRoSet = false;
};

} // namespace dfir
