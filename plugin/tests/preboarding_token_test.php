<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use GlpiPlugin\Onboarding\PreboardingToken;

$t = new TestRunner();

$secret = 'preboarding-hmac-super-secret-2026';
$now = 1765200000;

// 1. Generate and verify stateless HMAC-SHA256 token.
$token = PreboardingToken::generate(
    caseId: 'ARR-2026-PRE01',
    employeeEmail: 'camille.laurent@example.org',
    secret: $secret,
    ttlSeconds: 86400,
    now: $now,
    meta: ['full_name' => 'Camille Laurent', 'effective_date' => '2026-08-01']
);

$t->assertTrue(!str_contains($token, $secret), 'Token never exposes HMAC secret');

$claims = PreboardingToken::verify($token, $secret, $now + 3600);
$t->assertSame('ARR-2026-PRE01', $claims['case_id'], 'Verified case_id matches');
$t->assertSame('camille.laurent@example.org', $claims['email'], 'Verified email matches');
$t->assertSame('Camille Laurent', $claims['meta']['full_name'], 'Verified display meta matches');
$t->assertSame($now + 86400, $claims['exp'], 'Expiry timestamp computed accurately');

$url = PreboardingToken::buildUrl('https://glpi.example.org/', $token);
$t->assertTrue(
    str_starts_with($url, 'https://glpi.example.org/plugins/onboarding/front/preboarding.php?token='),
    'Pre-boarding URL points to front/preboarding.php'
);

// 2. Tampered payload or wrong secret rejected (constant-time hash_equals).
[$payloadPart, $sigPart] = explode('.', $token);
$tampered = $payloadPart . 'x.' . $sigPart;

$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => PreboardingToken::verify($tampered, $secret, $now + 10),
    'Tampered token payload rejected'
);
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => PreboardingToken::verify($token, 'wrong-secret', $now + 10),
    'Wrong HMAC secret rejected'
);

// 3. Expired token rejected.
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => PreboardingToken::verify($token, $secret, $now + 86401),
    'Expired token rejected'
);

// 4. Out-of-bounds TTL rejected.
$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => PreboardingToken::generate('ARR-1', 'a@example.org', $secret, 60, $now),
    'TTL below 300s rejected'
);

// 5. Submission validation (AZERTY/QWERTY, equipment choice, shipping address, display name).
$valid = PreboardingToken::validateSubmission([
    'preferred_display_name' => '  Camille   Laurent ',
    'shipping_address'       => '12 Rue de la Paix, 75002 Paris, France',
    'keyboard_layout'        => 'azerty',
    'equipment_choice'       => 'laptop-linux',
]);
$t->assertSame('Camille Laurent', $valid['preferred_display_name'], 'Normalizes whitespace in preferred display name');
$t->assertSame('AZERTY', $valid['keyboard_layout'], 'Normalizes keyboard layout to uppercase AZERTY');
$t->assertSame('laptop-linux', $valid['equipment_choice'], 'Accepts allowlisted equipment choice');

$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => PreboardingToken::validateSubmission([
        'preferred_display_name' => 'Camille',
        'shipping_address'       => '12 Rue de la Paix, Paris',
        'keyboard_layout'        => 'DVORAK-EVIL',
        'equipment_choice'       => 'laptop-linux',
    ]),
    'Disallowed keyboard layout rejected'
);

$t->assertThrows(
    InvalidArgumentException::class,
    static fn() => PreboardingToken::validateSubmission([
        'preferred_display_name' => 'Camille',
        'shipping_address'       => '12 Rue de la Paix, Paris',
        'keyboard_layout'        => 'QWERTY',
        'equipment_choice'       => 'laptop-linux',
        'initial_password'       => 'Secret123!',
    ]),
    'Pre-boarding submission enforces zero-plaintext password invariant'
);

$t->finish('preboarding_token_test');
