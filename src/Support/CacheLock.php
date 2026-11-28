<?php

declare(strict_types=1);

namespace Infocyph\OTP\Support;

use Infocyph\CacheLayer\Cache\AtomicCacheInterface;
use Infocyph\CacheLayer\Cache\AtomicCacheProviderInterface;
use Infocyph\CacheLayer\Cache\AuthenticationStateCacheInterface;
use Infocyph\CacheLayer\Cache\Lock\LockHandle;
use Infocyph\CacheLayer\Cache\Lock\LockProviderInterface;
use Infocyph\CacheLayer\Cache\Lock\MemcachedLockProvider;
use Infocyph\CacheLayer\Cache\Lock\PdoLockProvider;
use Infocyph\CacheLayer\Cache\Lock\RedisLockProvider;
use Infocyph\CacheLayer\Integration\Runwire\RunwireExecutionContext;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** @internal */
final class CacheLock
{
    private const float LEASE_SECONDS = 30.0;

    private const float WAIT_SECONDS = 1.0;

    /**
     * @throws \InvalidArgumentException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Throwable
     */
    public static function advance(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $value,
        ?int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire = null,
    ): bool {
        RunwireState::checkpoint($runwire);
        $atomic = self::assertSafe($cache);
        if ($atomic !== null) {
            return AtomicState::advance($cache, $atomic, $stateKey, $value, $ttl, $stateName, $runwire);
        }

        return self::advanceWithLock($cache, $stateKey, $lockKey, $value, $ttl, $stateName, $runwire);
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function assertLockSafe(AuthenticationStateCacheInterface $cache): void
    {
        self::assertSafe($cache);
        if ($cache->authenticationStateLock() === null) {
            throw new InvalidArgumentException('Authentication state caches must provide a coordinated lock capability.');
        }
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function assertSafe(AuthenticationStateCacheInterface $cache): ?AtomicCacheInterface
    {
        self::assertAuthenticationStateSafe($cache);
        $atomic = self::atomicCapability($cache);
        if ($atomic !== null) {
            return $atomic;
        }

        $locks = $cache->authenticationStateLock();
        if ($locks === null) {
            throw new InvalidArgumentException(
                'Authentication state caches must provide an atomic or coordinated lock capability.',
            );
        }
        if (self::lockRequiresAtomic(self::effectiveLock($locks))) {
            throw new InvalidArgumentException(
                'Lease-based authentication state locks require a backend atomic capability.',
            );
        }

        return null;
    }

    /**
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     */
    public static function checkpoint(?RunwireExecutionContext $runwire): void
    {
        RunwireState::checkpoint($runwire);
    }

    /**
     * @throws \InvalidArgumentException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Throwable
     */
    public static function consumeOnce(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire = null,
    ): bool {
        RunwireState::checkpoint($runwire);
        $atomic = self::assertSafe($cache);
        if ($atomic !== null) {
            return AtomicState::claim($cache, $atomic, $stateKey, 1, $ttl, $stateName, $runwire);
        }

        return self::consumeOnceWithLock($cache, $stateKey, $lockKey, $ttl, $stateName, $runwire);
    }

    /**
     * @throws \InvalidArgumentException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Throwable
     */
    public static function consumeReserved(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire = null,
        ?int $expiresAt = null,
    ): bool {
        RunwireState::checkpoint($runwire);
        if ($ttl < 1) {
            throw new InvalidArgumentException('Reserved authentication state TTL must be positive.');
        }
        $atomic = self::assertSafe($cache);
        if ($atomic !== null) {
            return AtomicState::consumeReserved($cache, $atomic, $stateKey, $ttl, $stateName, $runwire, $expiresAt);
        }

        return self::consumeReservedWithLock($cache, $stateKey, $lockKey, $ttl, $stateName, $runwire, $expiresAt);
    }

    /**
     * @throws \Infocyph\Runwire\Exception\CancelledException
     * @throws \LogicException
     * @throws \RuntimeException
     */
    public static function ensureOwned(
        LockProviderInterface $locks,
        LockHandle $handle,
        ?RunwireExecutionContext $runwire = null,
    ): void {
        if ($runwire !== null) {
            RunwireState::checkpoint($runwire);
        }
        if (!$locks->refresh($handle, self::LEASE_SECONDS)) {
            throw new RuntimeException('The OTP state lock was lost before mutation.');
        }
        if ($runwire !== null) {
            RunwireState::checkpoint($runwire);
        }
    }

    /**
     * @throws \InvalidArgumentException
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Throwable
     */
    public static function reserveOnce(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire = null,
    ): bool {
        RunwireState::checkpoint($runwire);
        if ($ttl < 1) {
            throw new InvalidArgumentException('Reserved authentication state TTL must be positive.');
        }
        $atomic = self::assertSafe($cache);
        if ($atomic !== null) {
            return AtomicState::claim($cache, $atomic, $stateKey, 0, $ttl, $stateName, $runwire);
        }

        return self::reserveOnceWithLock($cache, $stateKey, $lockKey, $ttl, $stateName, $runwire);
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function stateAtomic(AuthenticationStateCacheInterface $cache): ?AtomicCacheInterface
    {
        $atomic = self::assertSafe($cache);
        if ($atomic === null) {
            return null;
        }

        $locks = $cache->authenticationStateLock();
        if ($locks !== null) {
            $locks = self::effectiveLock($locks);
        }

        return $locks === null || $locks instanceof PdoLockProvider || self::lockRequiresAtomic($locks)
            ? $atomic
            : null;
    }

    /**
     * @template T
     * @param callable(LockProviderInterface, LockHandle): T $operation
     * @return T
     * @throws \InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Throwable
     */
    public static function synchronized(
        AuthenticationStateCacheInterface $cache,
        string $key,
        callable $operation,
        ?RunwireExecutionContext $runwire = null,
    ): mixed {
        RunwireState::checkpoint($runwire);
        self::assertLockSafe($cache);

        return self::synchronizedKnownSafe($cache, $key, $operation, $runwire);
    }

    /**
     * @template T
     * @param bool $readCurrent Whether the lock-coordinated transition needs the previous value; atomic transitions always read it.
     * @param callable(mixed): array{
     *     result:T,
     *     replacement?:mixed,
     *     ttl?:int|null,
     *     delete?:bool,
     *     failure?:string
     * } $transition
     * @return T
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \RuntimeException
     * @throws \Throwable
     */
    public static function transition(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        string $stateName,
        callable $transition,
        ?RunwireExecutionContext $runwire = null,
        bool $readCurrent = true,
    ): mixed {
        RunwireState::checkpoint($runwire);
        $atomic = self::stateAtomic($cache);
        if ($atomic !== null) {
            return AtomicState::transition($cache, $atomic, $stateKey, $stateName, $transition, $runwire);
        }

        return self::synchronizedKnownSafe(
            $cache,
            $lockKey,
            function (LockProviderInterface $locks, LockHandle $handle) use (
                $cache,
                $stateKey,
                $stateName,
                $transition,
                $runwire,
                $readCurrent,
            ): mixed {
                $decision = $transition($readCurrent ? $cache->get($stateKey) : null);
                if (!array_key_exists('replacement', $decision)) {
                    return $decision['result'];
                }

                self::ensureOwned($locks, $handle, $runwire);
                $mutated = ($decision['delete'] ?? false)
                    ? $cache->delete($stateKey)
                    : $cache->set($stateKey, $decision['replacement'], $decision['ttl'] ?? null);
                if (!$mutated) {
                    throw new RuntimeException(
                        $decision['failure'] ?? ('Unable to transition ' . $stateName . ' state.'),
                    );
                }

                return $decision['result'];
            },
            $runwire,
        );
    }

    /**
     * @throws \RuntimeException
     * @throws \Throwable
     */
    private static function advanceWithLock(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $value,
        ?int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire,
    ): bool {
        return self::synchronizedKnownSafe(
            $cache,
            $lockKey,
            function (LockProviderInterface $locks, LockHandle $handle) use ($cache, $stateKey, $value, $ttl, $stateName, $runwire): bool {
                $current = $cache->get($stateKey);
                if ($current !== null && !is_int($current)) {
                    throw new RuntimeException('Invalid ' . $stateName . ' state in CacheLayer.');
                }
                if ($current !== null && $value <= $current) {
                    return false;
                }
                self::storeLocked($cache, $locks, $handle, $stateKey, $value, $ttl, 'Unable to store ' . $stateName . ' state.', $runwire);

                return true;
            },
            $runwire,
        );
    }

    /**
     * @throws \InvalidArgumentException
     */
    private static function assertAuthenticationStateSafe(AuthenticationStateCacheInterface $cache): void
    {
        if ($cache->isFailOpen()) {
            throw new InvalidArgumentException('Authentication state caches must be configured fail-closed.');
        }
        if (!$cache->hasPayloadIntegrity()) {
            throw new InvalidArgumentException('Authentication state caches must enable payload integrity.');
        }
        if (!$cache->isAuthoritative()) {
            throw new InvalidArgumentException('Authentication state caches must use one authoritative direct backend.');
        }
    }

    private static function atomicCapability(AuthenticationStateCacheInterface $cache): ?AtomicCacheInterface
    {
        return $cache instanceof AtomicCacheProviderInterface ? $cache->atomic() : null;
    }

    /**
     * @throws \RuntimeException
     * @throws \Throwable
     */
    private static function consumeOnceWithLock(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire,
    ): bool {
        return self::synchronizedKnownSafe(
            $cache,
            $lockKey,
            function (LockProviderInterface $locks, LockHandle $handle) use ($cache, $stateKey, $ttl, $stateName, $runwire): bool {
                $current = $cache->get($stateKey);
                if ($current !== null && $current !== 1) {
                    throw new RuntimeException('Invalid ' . $stateName . ' token in CacheLayer.');
                }
                if ($current === 1) {
                    return false;
                }
                self::storeLocked($cache, $locks, $handle, $stateKey, 1, $ttl, 'Unable to store ' . $stateName . ' token.', $runwire);

                return true;
            },
            $runwire,
        );
    }

    /**
     * @throws \RuntimeException
     * @throws \Throwable
     */
    private static function consumeReservedWithLock(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire,
        ?int $expiresAt,
    ): bool {
        return self::synchronizedKnownSafe(
            $cache,
            $lockKey,
            function (LockProviderInterface $locks, LockHandle $handle) use ($cache, $stateKey, $ttl, $stateName, $runwire, $expiresAt): bool {
                $current = $cache->get($stateKey);
                if ($current === null || $current === 1) {
                    return false;
                }
                if ($current !== 0) {
                    throw new RuntimeException('Invalid ' . $stateName . ' reservation in CacheLayer.');
                }
                self::ensureOwned($locks, $handle, $runwire);
                $remaining = $expiresAt === null ? $ttl : $expiresAt - time();
                if ($remaining < 1) {
                    return false;
                }
                if (!$cache->set($stateKey, 1, $remaining)) {
                    throw new RuntimeException('Unable to consume reserved ' . $stateName . '.');
                }

                return true;
            },
            $runwire,
        );
    }

    private static function effectiveLock(LockProviderInterface $locks): LockProviderInterface
    {
        while ($locks instanceof PdoLockProvider) {
            $effective = $locks->effectiveLockProvider();
            if ($effective === $locks) {
                break;
            }

            $locks = $effective;
        }

        return $locks;
    }

    private static function lockRequiresAtomic(LockProviderInterface $locks): bool
    {
        return $locks instanceof MemcachedLockProvider || $locks instanceof RedisLockProvider;
    }

    /**
     * @throws \RuntimeException
     * @throws \Throwable
     */
    private static function reserveOnceWithLock(
        AuthenticationStateCacheInterface $cache,
        string $stateKey,
        string $lockKey,
        int $ttl,
        string $stateName,
        ?RunwireExecutionContext $runwire,
    ): bool {
        return self::synchronizedKnownSafe(
            $cache,
            $lockKey,
            function (LockProviderInterface $locks, LockHandle $handle) use ($cache, $stateKey, $ttl, $stateName, $runwire): bool {
                $current = $cache->get($stateKey);
                if ($current === 0 || $current === 1) {
                    return false;
                }
                if ($current !== null) {
                    throw new RuntimeException('Invalid ' . $stateName . ' reservation in CacheLayer.');
                }
                self::storeLocked($cache, $locks, $handle, $stateKey, 0, $ttl, 'Unable to reserve ' . $stateName . '.', $runwire);

                return true;
            },
            $runwire,
        );
    }

    /**
     * @throws \Psr\SimpleCache\InvalidArgumentException
     * @throws \RuntimeException
     * @throws \LogicException
     */
    private static function storeLocked(
        AuthenticationStateCacheInterface $cache,
        LockProviderInterface $locks,
        LockHandle $handle,
        string $stateKey,
        int $value,
        ?int $ttl,
        string $failure,
        ?RunwireExecutionContext $runwire,
    ): void {
        self::ensureOwned($locks, $handle, $runwire);
        if (!$cache->set($stateKey, $value, $ttl)) {
            throw new RuntimeException($failure);
        }
    }

    /**
     * @template T
     * @param callable(LockProviderInterface, LockHandle): T $operation
     * @return T
     * @throws \RuntimeException
     * @throws \Throwable
     */
    private static function synchronizedKnownSafe(
        AuthenticationStateCacheInterface $cache,
        string $key,
        callable $operation,
        ?RunwireExecutionContext $runwire,
    ): mixed {
        $locks = $cache->authenticationStateLock()
            ?? throw new InvalidArgumentException('Authentication state caches must provide a coordinated lock capability.');
        $handle = $runwire === null
            ? $locks->acquire($key, self::WAIT_SECONDS, self::LEASE_SECONDS)
            : RunwireState::acquireLock($locks, $key, $runwire, self::WAIT_SECONDS, self::LEASE_SECONDS);
        if ($handle === null) {
            RunwireState::checkpoint($runwire);

            throw new RuntimeException('Unable to acquire the OTP state lock.');
        }

        try {
            RunwireState::checkpoint($runwire);
            $result = $operation($locks, $handle);
        } catch (Throwable $failure) {
            try {
                $locks->release($handle);
            } catch (Throwable) {
            }

            throw $failure;
        }

        try {
            $locks->release($handle);
        } catch (Throwable) {
        }

        return $result;
    }
}
