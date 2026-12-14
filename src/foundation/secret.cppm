/*!
 * @file        src/foundation/secret.cppm
 * @brief       Secret ownership and scrubbing.
 *
 * @details
 * Provides explicit secret exposure and best-effort erasure of owned buffers.
 *
 * @author      Kambiz Asadzadeh
 * @since       05 Aug 2026
 * @copyright   Copyright (c) 2026 Genyleap.
 * @license     See LICENSE in repository root (MIT).
 */

module;

#include <concepts>
#include <cstddef>
#include <string>
#include <type_traits>
#include <utility>

export module openproof.foundation:secret;

export namespace openproof::foundation {

/**
 * @brief Overwrites @p size bytes at @p data so that the write cannot be elided.
 *
 * A plain memset over a buffer that is about to die is dead-store-eliminated by
 * every optimizing compiler. This function performs the write through a volatile
 * view and issues a barrier so the store survives.
 *
 * @warning Best-effort. It cannot recover copies the runtime already made: a
 *          reallocated std::string, a swapped page, or a core dump may still
 *          hold the value. Wiping reduces the exposure window; it is not a
 *          guarantee of erasure.
 *
 * @pre @p data is non-null whenever @p size is non-zero. A null pointer with a
 *      non-zero length would mean a caller believes it is erasing a credential
 *      that is not there -- a silent no-op is the wrong answer to that.
 *      Enforced by foundation::requireInvariant in the definition rather than
 *      this declaration: GCC 16.1.0 silently drops a precondition attached to a
 *      declaration whose definition is out-of-line in a module implementation
 *      unit (verified by reduced test case).
 * @param data Data.
 * @param size Size.
 */
void secureWipe(void* data, std::size_t size) noexcept;

/**
 * @brief Scrub an rvalue std::string after ownership transfer.
 *
 * Moving short strings can copy their characters into the destination while
 * setting the source's logical size to zero. Its original characters may
 * remain in the source's inline storage, beyond size(). Re-expose at most the
 * original logical bytes only when they still fit the moved-from capacity;
 * then explicitly wipe. For heap-transfer moves, the destination owns the
 * original allocation and this function does not touch it.
 *
 * Best effort across standard-library implementations; a source with lost
 * capacity cannot be safely resized. Never reads or writes past size().
 * @param source Source.
 * @param originalSize Original size.
 */
void wipeMovedFromString(std::string& source, std::size_t originalSize) noexcept;

/**
 * @brief Types whose storage can be wiped in place before destruction.
 */
template <typename T>
concept ContiguouslyWipeable = requires(T& value) {
    { value.data() };
    { value.size() } -> std::convertible_to<std::size_t>;
};

/**
 * @brief A value that must never reach a log, an error message, or a response.
 *
 * Redaction here is a property of the type, not a convention the caller has to
 * remember. The class deliberately provides:
 *
 *   - no @c operator<<,
 *   - no @c std::formatter specialization,
 *   - no implicit conversion to the wrapped type,
 *   - no comparison operators.
 *
 * Consequently `logger.info("k", secret)` and `std::format("{}", secret)` are
 * compile errors rather than a production incident. Reading the value requires
 * the deliberately conspicuous @ref expose().
 *
 * Comparisons are omitted on purpose: comparing a credential with @c == is
 * timing-observable. Use the constant-time comparison in openproof::security.
 *
 * The type is move-only (RES-004) so that a credential is not duplicated by an
 * accidental copy; @c clone() makes duplication explicit where it is needed.
 *
 * @tparam T The wrapped value type, typically std::string.
 * @note Not thread-safe. A Secret has one owner at a time.
 */
template <typename T>
class Secret final {
public:
    /** @brief Constructs an empty secret. */
    Secret() = default;

    /** @brief Takes ownership of an rvalue and scrubs its inline source.
     * @param value Input @c T. May be moved from.
     */
    explicit Secret(T&& value) noexcept(std::is_nothrow_move_constructible_v<T>)
        : m_value(std::move(value))
    {
        if constexpr (std::is_same_v<T, std::string>) {
            wipeMovedFromString(value, m_value.size());
        }
    }

    /** @brief Explicitly wraps a copy of a caller-owned lvalue.
     * @param value Input @c T. Keep the referenced object alive while in use.
     */
    explicit Secret(const T& value) : m_value(value) {}

    // C++26 delete-with-reason: the diagnostic explains the rule instead of
    // just reporting that the function is deleted, so the fix is obvious at the
    // point of misuse.
    /** Copy construction is disabled. Use an explicit clone for a second owner. */
    Secret(const Secret&) = delete("a secret must not be duplicated implicitly; call clone() when duplication is genuinely intended");
    /** Copy assignment is disabled. Use an explicit clone for a second owner. */
    Secret& operator=(const Secret&) = delete("a secret must not be duplicated implicitly; call clone() when duplication is genuinely intended");

    /**
     * Transfer state from the source object.
     * @param other Object whose state is transferred.
     */
    Secret(Secret&& other) noexcept(std::is_nothrow_move_constructible_v<T>)
        : m_value(std::move(other.m_value))
    {
        if constexpr (std::is_same_v<T, std::string>) {
            wipeMovedFromString(other.m_value, m_value.size());
        } else {
            other.wipe();
        }
    }

    /**
     * Replace the current state by move assignment.
     * @param other Object whose state is transferred.
     * @return Reference to the updated object.
     */
    Secret& operator=(Secret&& other) noexcept(std::is_nothrow_move_assignable_v<T>)
    {
        if (this != &other) {
            wipe();
            m_value = std::move(other.m_value);
            if constexpr (std::is_same_v<T, std::string>) {
                wipeMovedFromString(other.m_value, m_value.size());
            } else {
                other.wipe();
            }
        }
        return *this;
    }

    /** Release the resources held by this secret. */
    ~Secret()
    {
        wipe();
    }

    /**
     * @brief Returns the wrapped value.
     *
     * Named to be conspicuous at the call site and in review. Every use is a
     * place where a credential leaves its protective wrapper, so keep the
     * resulting reference's lifetime as short as possible and never store it.
     * @return A reference to the underlying value. Keep its owner alive while using it.
     */
    [[nodiscard]] const T& expose() const noexcept
    {
        return m_value;
    }

    /** @brief Returns the length of the wrapped value without exposing it.
     * @return Number of elements currently stored.
     */
    [[nodiscard]] std::size_t size() const noexcept
        requires ContiguouslyWipeable<T>
    {
        return m_value.size();
    }

    /** @brief Returns true when no value is held.
     * @return True if the value is empty.
     */
    [[nodiscard]] bool empty() const noexcept
        requires ContiguouslyWipeable<T>
    {
        return m_value.empty();
    }

    /** @brief Explicitly duplicates the secret, since copying is disabled.
     * @return An independent copy owned by the caller.
     */
    [[nodiscard]] Secret clone() const
    {
        return Secret{T{m_value}};
    }

private:
    void wipe() noexcept
    {
        if constexpr (ContiguouslyWipeable<T>) {
            if (m_value.size() != 0U) {
                secureWipe(static_cast<void*>(m_value.data()),
                           m_value.size() * sizeof(*m_value.data()));
            }
        }

        if constexpr (requires(T& value) { value.clear(); }) {
            m_value.clear();
        } else {
            m_value = T{};
        }
    }

    T m_value{};
};

/** @brief The common case: a secret string such as a client secret or API key. */
using SecretString = Secret<std::string>;

}
