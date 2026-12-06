#include "audit_kafka.h"
#include "keytab.h"

#include <gssapi/gssapi_krb5.h>
#include <librdkafka/rdkafka.h>
#include <nlohmann/json.hpp>
#include <pthread.h>
#include <signal.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {
const char *value(const char *s) { return s ? s : ""; }

struct Settings {
    std::string brokers, topic, protocol, mechanism, principal, keytab, service, ca, username, password;
    int timeout;

    explicit Settings(const GpAuditKafkaConfig& c)
        : brokers(value(c.brokers)), topic(value(c.topic)), protocol(value(c.security_protocol)),
          mechanism(value(c.sasl_mechanism)), principal(value(c.principal)), keytab(value(c.keytab)),
          service(value(c.service_name)), ca(value(c.ca_file)), username(value(c.username)),
          password(value(c.password)), timeout(c.timeout_ms) {}

    auto fields() const {
        return std::tie(brokers, topic, protocol, mechanism, principal, keytab, service, ca, username, password, timeout);
    }
};

class Producer {
    using Conf = std::unique_ptr<rd_kafka_conf_t, decltype(&rd_kafka_conf_destroy)>;
    using Cache = std::unique_ptr<GpKeytabCache, decltype(&gp_keytab_cache_free)>;
    Settings settings;
    Cache cache{nullptr, gp_keytab_cache_free};
    std::atomic<bool> cacheError{false};
    rd_kafka_t *client = nullptr;
    size_t awaiting = 0;
    rd_kafka_resp_err_t failure = RD_KAFKA_RESP_ERR_NO_ERROR;

    static void set(rd_kafka_conf_t *conf, const char *name, const std::string& val) {
        if (rd_kafka_conf_set(conf, name, val.c_str(), nullptr, 0) != RD_KAFKA_CONF_OK)
            throw std::runtime_error(std::string("Invalid Kafka option ") + name);
    }

    static rd_kafka_resp_err_t selectCache(rd_kafka_t *, rd_kafka_thread_type_t type, const char *, void *opaque) {
        if (type == RD_KAFKA_THREAD_BROKER) {
            auto& self = *static_cast<Producer *>(opaque);
            OM_uint32 minor = 0;
            if (gss_krb5_ccache_name(&minor, gp_keytab_cache_name(self.cache.get()), nullptr) != GSS_S_COMPLETE) {
                self.cacheError.store(true);
                return RD_KAFKA_RESP_ERR__AUTHENTICATION;
            }
        }
        return RD_KAFKA_RESP_ERR_NO_ERROR;
    }

    static rd_kafka_resp_err_t onNew(rd_kafka_t *rk, const rd_kafka_conf_t *, void *opaque, char *, size_t) {
        return rd_kafka_interceptor_add_on_thread_start(rk, "gp-pdp-private-ccache", selectCache, opaque);
    }

    static void delivered(rd_kafka_t *, const rd_kafka_message_t *message, void *opaque) {
        auto& self = *static_cast<Producer *>(opaque);
        if (message->err) self.failure = message->err;
        --self.awaiting; // delivery reports run on the producer thread's poll
    }

    void security(rd_kafka_conf_t *conf) {
        const auto& s = settings;
        set(conf, "security.protocol", s.protocol);
        if (s.protocol == "SSL" || s.protocol == "SASL_SSL") {
            set(conf, "enable.ssl.certificate.verification", "true");
            set(conf, "ssl.endpoint.identification.algorithm", "https");
            if (!s.ca.empty()) set(conf, "ssl.ca.location", s.ca);
        }
        if (s.protocol == "SASL_SSL" || s.protocol == "SASL_PLAINTEXT") {
            set(conf, "sasl.mechanism", s.mechanism);
            if (s.mechanism == "GSSAPI") {
                char error[256] = {};
                cache.reset(gp_keytab_cache_open(s.keytab.c_str(), s.principal.c_str(), error, sizeof(error)));
                if (!cache) throw std::runtime_error(std::string("Kafka authentication: ") + error);
                set(conf, "sasl.kerberos.principal", s.principal);
                set(conf, "sasl.kerberos.service.name", s.service);
                // librdkafka otherwise launches kinit using system(). Our
                // producer owns a MIT MEMORY cache; rotation rebuilds it.
                set(conf, "sasl.kerberos.min.time.before.relogin", "0");
                if (rd_kafka_conf_interceptor_add_on_new(conf, "gp-pdp-kafka", onNew, this))
                    throw std::runtime_error("Cannot configure the Kafka credential cache");
            } else if (s.mechanism == "PLAIN" || s.mechanism == "SCRAM-SHA-256" || s.mechanism == "SCRAM-SHA-512") {
                if (s.username.empty() || s.password.empty()) throw std::runtime_error("Kafka SASL requires a username and password");
                set(conf, "sasl.username", s.username);
                set(conf, "sasl.password", s.password);
            } else {
                throw std::runtime_error("Unsupported Kafka SASL mechanism");
            }
        } else if (s.protocol != "PLAINTEXT" && s.protocol != "SSL") {
            throw std::runtime_error("Unsupported Kafka security protocol");
        }
    }

public:
    int progress() {
        rd_kafka_poll(client, 0);
        if (cacheError.load()) throw std::runtime_error("Cannot select Kafka Kerberos credential cache");
        if (failure) throw std::runtime_error(std::string("Kafka audit delivery failed: ") + rd_kafka_err2str(failure));
        if (awaiting) {
            char diagnostic[128] = {};
            auto fatal = rd_kafka_fatal_error(client, diagnostic, sizeof(diagnostic));
            if (fatal) throw std::runtime_error(std::string("Kafka producer failed: ") + rd_kafka_err2str(fatal));
            return 1;
        }
        return 0;
    }

    explicit Producer(const Settings& s) : settings(s) {
        if (s.brokers.empty() || s.topic.empty() || s.timeout <= 0)
            throw std::runtime_error("Kafka requires brokers, topic and a positive timeout");
        Conf cfg(rd_kafka_conf_new(), rd_kafka_conf_destroy);
        if (!cfg) throw std::bad_alloc();
        auto *conf = cfg.get();
        set(conf, "bootstrap.servers", s.brokers);
        set(conf, "client.id", "gp-pdp-audit");
        set(conf, "enable.idempotence", "true");
        set(conf, "acks", "all");
        set(conf, "message.timeout.ms", std::to_string(s.timeout));
        set(conf, "log_level", "0");
        security(conf);
        rd_kafka_conf_set_dr_msg_cb(conf, delivered);
        rd_kafka_conf_set_opaque(conf, this);
        char diagnostic[512] = {};
        client = rd_kafka_new(RD_KAFKA_PRODUCER, conf, diagnostic, sizeof(diagnostic));
        if (!client) throw std::runtime_error("Cannot initialize Kafka producer; check broker and security settings");
        cfg.release(); // ownership transferred on success
    }

    ~Producer() {
        rd_kafka_purge(client, RD_KAFKA_PURGE_F_QUEUE | RD_KAFKA_PURGE_F_INFLIGHT);
        rd_kafka_destroy(client);  // joins broker threads before releasing cache
    }

    bool current(const Settings& s) const {
        return settings.fields() == s.fields() &&
               (!cache || gp_keytab_cache_current(cache.get(), s.keytab.c_str(), s.principal.c_str()));
    }

    void submit(std::string& record) {
        auto err = rd_kafka_producev(client, RD_KAFKA_V_TOPIC(settings.topic.c_str()),
                       RD_KAFKA_V_VALUE(static_cast<void *>(record.data()), record.size()),
                       RD_KAFKA_V_MSGFLAGS(RD_KAFKA_MSG_F_COPY), RD_KAFKA_V_END);
        if (err) throw std::runtime_error(std::string("Kafka audit delivery failed: ") + rd_kafka_err2str(err));
        ++awaiting;
    }
};

// Validate the full batch before submitting a record. Each event is a Kafka
// message with a null key, as in Apache's KafkaAuditProvider.
std::vector<std::string> encodeRecords(const std::string& documents) {
    auto array = nlohmann::ordered_json::parse(documents, nullptr, false);
    if (!array.is_array() || array.empty()) throw std::runtime_error("Invalid Kafka audit event array");
    std::set<std::string> ids;
    std::vector<std::string> records;
    records.reserve(array.size());
    for (const auto& event : array) {
        const auto id = event.find("id");
        if (!event.is_object() || id == event.end() || !id->is_string() ||
            id->get_ref<const std::string&>().empty() || !ids.insert(id->get_ref<const std::string&>()).second)
            throw std::runtime_error("Kafka audit event requires a unique, nonempty string id");
        records.emplace_back(event.dump());
    }
    return records;
}

using Clock = std::chrono::steady_clock;

struct Batch {
    std::string documents;
    Clock::time_point deadline;
    int result = 1;
    char error[256] = {};

    Batch(const char *data, size_t length, int timeout)
        : documents(data, length), deadline(Clock::now() + std::chrono::milliseconds(timeout)) {}
};

struct Session {
    explicit Session(Settings s) : settings(std::move(s)) {}
    const Settings settings;
    std::mutex mutex;
    std::condition_variable changed;
    std::shared_ptr<Batch> batch;
    std::atomic<bool> stopping{false};
    bool launched = false;  // accessed only on the SQL backend's main thread
    std::atomic<bool> finished{false};

    void stop() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            stopping = true;
        }
        changed.notify_one();
    }

    void run() {
        std::unique_ptr<Producer> producer;
        for (;;) {
            std::shared_ptr<Batch> job;
            {
                std::unique_lock<std::mutex> lock(mutex);
                changed.wait(lock, [&]{ return stopping || (batch && batch->result == 1); });
                if (stopping) break;
                job = batch;
            }
            char error[256] = {};
            try {
                if (!producer || !producer->current(settings)) {
                    producer.reset();
                    producer = std::make_unique<Producer>(settings);
                }
                if (stopping) break;
                for (auto& record : encodeRecords(job->documents)) {
                    // Cancellation and each nonblocking submit are serialized.
                    // Even a slow KDC or a large batch cannot start another
                    // send once the backend has retired this request.
                    std::lock_guard<std::mutex> lock(mutex);
                    if (stopping) break;
                    if (Clock::now() >= job->deadline)
                        throw std::runtime_error("Kafka audit acknowledgment timed out");
                    producer->submit(record);
                }
                while (!stopping) {
                    if (Clock::now() >= job->deadline)
                        throw std::runtime_error("Kafka audit acknowledgment timed out");
                    if (!producer->progress()) break;
                    std::unique_lock<std::mutex> lock(mutex);
                    changed.wait_for(lock, std::chrono::milliseconds(20), [&]{ return stopping.load(); });
                }
            } catch (const std::exception& e) {
                std::snprintf(error, sizeof(error), "%s", e.what());
            } catch (...) {
                std::snprintf(error, sizeof(error), "Kafka audit delivery failed");
            }
            {
                std::lock_guard<std::mutex> lock(mutex);
                if (stopping) break;
                job->result = *error ? -1 : 0;
                std::snprintf(job->error, sizeof(job->error), "%s", error);
            }
            // Discard ambiguous records and cached topic authorization errors.
            // Do not join broker threads under the SQL backend's mutex.
            if (*error) producer.reset();
        }
        producer.reset();
        finished.store(true);
    }
};

// Only this backend's main thread creates or joins its helpers. One spare
// lets a subsequent query use new credentials while a cancelled KDC call exits.
struct Helper {
    std::weak_ptr<Session> owner;
    std::thread thread;

    void shutdown() {
        if (!thread.joinable()) return;
        if (auto session = owner.lock()) session->stop();
        thread.join();
    }

    ~Helper() { shutdown(); }
};

Helper helpers[2];
std::shared_ptr<Session> active;

void retire() {
    if (!active) return;
    active->stop();
    active.reset();
}

void launchIfAvailable(const std::shared_ptr<Session>& session) {
    if (session->launched) return;
    for (auto& helper : helpers) {
        auto previous = helper.owner.lock();
        if (previous && !previous->finished.load()) continue;
        helper.shutdown();
        // The helper and all its librdkafka children must inherit a blocked
        // signal mask before they can execute code in the GP6 process.
        sigset_t all, saved;
        sigfillset(&all);
        if (pthread_sigmask(SIG_BLOCK, &all, &saved))
            throw std::runtime_error("Cannot set Kafka thread signal mask");
        try {
            helper.thread = std::thread([session]{ session->run(); });
        } catch (...) {
            pthread_sigmask(SIG_SETMASK, &saved, nullptr);
            throw;
        }
        pthread_sigmask(SIG_SETMASK, &saved, nullptr);
        session->launched = true;
        helper.owner = session;
        return;
    }
}
}

extern "C" int gp_dsm_audit_kafka_send(const GpAuditKafkaConfig *config, const char *documents,
        size_t length, char *error, size_t error_cap) {
    if (error && error_cap) *error = '\0';
    try {
        if (!config || !documents || !length) throw std::runtime_error("Missing Kafka audit configuration or batch");
        Settings settings(*config);
        if (settings.timeout <= 0) throw std::runtime_error("Kafka requires a positive timeout");
        if (active && active->settings.fields() != settings.fields()) {
            const bool outstanding = static_cast<bool>(active->batch); // only this thread replaces batch
            retire();
            if (outstanding)
                throw std::runtime_error("Kafka destination or credentials changed while awaiting acknowledgment");
        }
        if (!active) active = std::make_shared<Session>(std::move(settings));
        std::unique_lock<std::mutex> lock(active->mutex);
        if (!active->batch) {
            active->batch = std::make_shared<Batch>(documents, length, active->settings.timeout);
            active->changed.notify_one();
        }
        auto& job = *active->batch;
        if (job.documents.compare(0, job.documents.size(), documents, length) != 0)
            throw std::runtime_error("Kafka audit batch changed while awaiting acknowledgment");
        if (job.result != 1) {
            int result = job.result;
            if (result == -1 && error && error_cap) std::snprintf(error, error_cap, "%s", job.error);
            active->batch.reset();
            return result;
        }
        if (Clock::now() >= job.deadline)
            throw std::runtime_error("Kafka audit acknowledgment timed out");
        lock.unlock();
        launchIfAvailable(active);
        return 1;
    } catch (const std::exception& e) {
        if (error && error_cap) std::snprintf(error, error_cap, "%s", e.what());
    } catch (...) {
        if (error && error_cap) std::snprintf(error, error_cap, "Kafka audit delivery failed");
    }
    retire();
    return -1;
}

extern "C" void gp_dsm_audit_kafka_close(void) {
    retire();
}

extern "C" void gp_dsm_audit_kafka_shutdown(void) {
    retire();
    for (auto& helper : helpers) helper.shutdown();
}
