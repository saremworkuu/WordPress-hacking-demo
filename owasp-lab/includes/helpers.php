<?php
/**
 * Shared helper functions for the OWASP Lab plugin.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Return the CTF flag string for a given OWASP category ID (e.g. 'a01' .. 'a10').
 *
 * @param string $id Category identifier.
 * @return string Flag string, or empty string if unknown.
 */
function lab_flag( string $id ): string {
	$flags = array(
		'a01' => 'FLAG{a01_idor_delete}',
		'a02' => 'FLAG{a02_cracked_md5}',
		'a03' => 'FLAG{a03_union_secret}',
		'a04' => 'FLAG{a04_free_checkout}',
		'a05' => 'FLAG{a05_config_leak}',
		'a06' => 'FLAG{a06_known_cve}',
		'a07' => 'FLAG{a07_weak_creds}',
		'a08' => 'FLAG{a08_object_injection}',
		'a09' => 'FLAG{a09_blind_spot}',
		'a10' => 'FLAG{a10_internal_meta}',
	);

	$key = strtolower( trim( $id ) );

	return $flags[ $key ] ?? '';
}
