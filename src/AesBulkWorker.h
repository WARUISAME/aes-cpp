#pragma once

#include <condition_variable>
#include <exception>
#include <mutex>
#include <system_error>
#include <thread>

namespace aes_detail {

// One shared worker bounds helper-thread usage when many callers encrypt or
// decrypt concurrently. A caller that cannot reserve the worker runs serially.
class AesBulkWorker {
public:
    AesBulkWorker() {
        if (std::thread::hardware_concurrency() == 1) return;
        try {
            worker_ = std::thread(&AesBulkWorker::process, this);
        } catch (const std::system_error&) {
            // Thread creation can fail without preventing serial operation.
        }
    }

    ~AesBulkWorker() {
        if (!worker_.joinable()) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
        }
        ready_.notify_one();
        worker_.join();
    }

    template <class Local, class Remote>
    bool tryRun(const Local& local, const Remote& remote) {
        if (!worker_.joinable()) return false;
        std::unique_lock<std::mutex> lock(mutex_, std::try_to_lock);
        if (!lock || active_) return false;

        Task task{[](const void* context) { (*static_cast<const Remote*>(context))(); }, &remote};
        active_ = true;
        pending_ = &task;
        lock.unlock();
        ready_.notify_one();

        std::exception_ptr error;
        try {
            local();
        } catch (...) {
            error = std::current_exception();
        }
        lock.lock();
        finished_.wait(lock, [&] { return task.completed; });
        active_ = false;
        lock.unlock();

        if (error) std::rethrow_exception(error);
        if (task.error) std::rethrow_exception(task.error);
        return true;
    }

private:
    struct Task {
        void (*call)(const void*);
        const void* context;
        std::exception_ptr error{};
        bool completed = false;
    };

    void process() {
        std::unique_lock<std::mutex> lock(mutex_);
        for (;;) {
            ready_.wait(lock, [&] { return pending_ || stopping_; });
            if (stopping_) return;
            Task* task = pending_;
            pending_ = nullptr;
            lock.unlock();
            try {
                task->call(task->context);
            } catch (...) {
                task->error = std::current_exception();
            }
            lock.lock();
            task->completed = true;
            finished_.notify_one();
        }
    }

    std::mutex mutex_;
    std::condition_variable ready_, finished_;
    Task* pending_ = nullptr;
    bool active_ = false;
    bool stopping_ = false;
    std::thread worker_;
};

inline AesBulkWorker& aesBulkWorker() {
    static AesBulkWorker worker;
    return worker;
}

} // namespace aes_detail
