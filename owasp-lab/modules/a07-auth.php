<?php
/**
 * A07:2021 - Identification and Authentication Failures (User Enumeration, No Lockout, Insecure Cookie Flags).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action( 'wp_ajax_nopriv_lab_login', 'lab_a07_login_handler' );
add_action( 'wp_ajax_lab_login', 'lab_a07_login_handler' );

/**
 * AJAX login handler demonstrating authentication weaknesses and fixes.
 */
function lab_a07_login_handler(): void {
	$username = isset( $_POST['username'] ) ? sanitize_user( wp_unslash( $_POST['username'] ), true ) : '';
	$password = isset( $_POST['password'] ) ? (string) wp_unslash( $_POST['password'] ) : '';

	if ( lab_secure() ) {
		// FIX: Enforce transient-based lockout after 5 failed attempts per IP/user, return generic errors, and set Secure/HttpOnly/SameSite cookie flags.
		$ip       = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'unknown';
		$lock_key = 'lab_a07_fail_' . md5( $ip . '|' . strtolower( $username ) );
		$attempts = (int) get_transient( $lock_key );

		if ( $attempts >= 5 ) {
			wp_send_json_error( array( 'message' => 'Too many failed login attempts. Try again later.' ), 429 );
		}

		$user = '' !== $username ? get_user_by( 'login', $username ) : false;
		if ( ! $user || ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			set_transient( $lock_key, $attempts + 1, 5 * MINUTE_IN_SECONDS );
			wp_send_json_error( array( 'message' => 'Invalid credentials' ), 401 );
		}

		delete_transient( $lock_key );

		$token = wp_generate_password( 24, false, false );
		setcookie(
			'lab_a07_session',
			$token,
			array(
				'expires'  => time() + HOUR_IN_SECONDS,
				'path'     => '/',
				'secure'   => true,
				'httponly' => true,
				'samesite' => 'Strict',
			)
		);

		$payload = array(
			'logged_in' => true,
			'user'      => $user->user_login,
		);
		if ( 'bob' === $user->user_login ) {
			$payload['flag'] = lab_flag( 'a07' );
		}

		wp_send_json_success( $payload );
	} else {
		// VULNERABLE: Distinct error messages reveal valid usernames, no rate limiting/lockout, and session cookie lacks Secure/HttpOnly/SameSite flags.
		$user = '' !== $username ? get_user_by( 'login', $username ) : false;
		if ( ! $user ) {
			wp_send_json_error( array( 'message' => 'No such user' ), 401 );
		}

		if ( ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			wp_send_json_error( array( 'message' => 'Wrong password' ), 401 );
		}

		$token = base64_encode( $user->user_login . '|' . time() );
		setcookie( 'lab_a07_session', $token, time() + HOUR_IN_SECONDS, '/', '', false, false );

		$payload = array(
			'logged_in' => true,
			'user'      => $user->user_login,
		);
		if ( 'bob' === $user->user_login ) {
			$payload['flag'] = lab_flag( 'a07' );
		}

		wp_send_json_success( $payload );
	}
}
