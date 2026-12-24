<?php
/**
 * A04:2021 - Insecure Design (Client-Supplied Price/Quantity & Unlimited OTP Brute Force).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_shortcode( 'nordwind_checkout', 'wp_owasp_a04_checkout_shortcode' );

function wp_owasp_a04_state_key(): string {
	$uid = get_current_user_id();
	if ( $uid > 0 ) {
		return 'nw_a04_order_u_' . $uid;
	}
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'anon';
	return 'nw_a04_order_g_' . md5( $ip );
}

/**
 * Shortcode [nordwind_checkout] for Nordwind gear checkout and OTP confirmation.
 */
function wp_owasp_a04_checkout_shortcode(): string {
	global $wpdb;

	$items_table = $wpdb->prefix . 'lab_items';
	$items       = $wpdb->get_results( "SELECT id, name, price FROM {$items_table} ORDER BY id ASC" );
	$state_key   = wp_owasp_a04_state_key();
	$feedback    = '';

	if ( isset( $_POST['nw_checkout_submit'] ) ) {
		$item_id = isset( $_POST['item_id'] ) ? absint( $_POST['item_id'] ) : 0;

		if ( wp_owasp_is_fixed( 'A04' ) ) {
			// FIX: Look up authoritative price server-side, require qty >= 1, and store OTP with 5-minute expiry and 5-attempt limit.
			$server_item = $wpdb->get_row(
				$wpdb->prepare( "SELECT id, name, price FROM {$items_table} WHERE id = %d", $item_id )
			);
			$qty = isset( $_POST['qty'] ) ? (int) $_POST['qty'] : 0;

			if ( ! $server_item ) {
				$feedback = '<p>Invalid gear item.</p>';
			} elseif ( $qty < 1 ) {
				$feedback = '<p>Quantity must be at least 1.</p>';
			} else {
				$total = (float) $server_item->price * $qty;
				$otp   = str_pad( (string) random_int( 0, 9999 ), 4, '0', STR_PAD_LEFT );
				set_transient(
					$state_key,
					array(
						'total'      => $total,
						'otp'        => $otp,
						'attempts'   => 0,
						'expires_at' => time() + ( 5 * MINUTE_IN_SECONDS ),
					),
					5 * MINUTE_IN_SECONDS
				);
				$feedback = '<p>Order pending: $' . esc_html( number_format( $total, 2 ) ) . '. Enter 4-digit OTP (max 5 attempts, 5 min expiry).</p>';
			}
		} else {
			// VULNERABLE: Trusts client-supplied price and quantity (including negative values) and creates an OTP with no expiry or attempt limit.
			$client_price = isset( $_POST['price'] ) ? (float) wp_unslash( $_POST['price'] ) : 0.0;
			$client_qty   = isset( $_POST['qty'] ) ? (int) wp_unslash( $_POST['qty'] ) : 0;
			$total        = $client_price * $client_qty;
			$otp          = str_pad( (string) wp_rand( 0, 9999 ), 4, '0', STR_PAD_LEFT );

			update_option(
				$state_key,
				array(
					'total' => $total,
					'otp'   => $otp,
				),
				false
			);
			$feedback = '<p>Order pending: $' . esc_html( number_format( $total, 2 ) ) . '. Enter 4-digit OTP to confirm.</p>';
		}
	}

	if ( isset( $_POST['nw_otp_submit'] ) ) {
		$submitted_otp = isset( $_POST['otp'] ) ? sanitize_text_field( wp_unslash( $_POST['otp'] ) ) : '';

		if ( wp_owasp_is_fixed( 'A04' ) ) {
			// FIX: Enforce OTP expiry and lock out after 5 failed attempts.
			$pending = get_transient( $state_key );
			if ( ! is_array( $pending ) || time() > (int) $pending['expires_at'] ) {
				delete_transient( $state_key );
				$feedback = '<p>No pending order or OTP expired.</p>';
			} elseif ( (int) $pending['attempts'] >= 5 ) {
				$feedback = '<p>Too many failed OTP attempts. Order locked.</p>';
			} elseif ( hash_equals( (string) $pending['otp'], $submitted_otp ) ) {
				delete_transient( $state_key );
				$feedback = '<p>Order confirmed! Total charged: $' . esc_html( number_format( (float) $pending['total'], 2 ) ) . '</p>';
			} else {
				$pending['attempts'] = (int) $pending['attempts'] + 1;
				set_transient( $state_key, $pending, max( 1, (int) $pending['expires_at'] - time() ) );
				$feedback = '<p>Invalid OTP (' . (int) $pending['attempts'] . '/5 attempts used).</p>';
			}
		} else {
			// VULNERABLE: Unlimited OTP attempts, no expiry, and awards flag when tampered total <= 0.
			$pending = get_option( $state_key );
			if ( ! is_array( $pending ) ) {
				$feedback = '<p>No pending order found.</p>';
			} elseif ( (string) $pending['otp'] === $submitted_otp ) {
				$total = (float) $pending['total'];
				delete_option( $state_key );
				$feedback = '<p>Order confirmed! Total charged: $' . esc_html( number_format( $total, 2 ) ) . '</p>';
				if ( $total <= 0 ) {
					$feedback .= '<p>Flag: <code>FLAG{a04_free_checkout}</code></p>';
				}
			} else {
				$feedback = '<p>Invalid OTP. Try again.</p>';
			}
		}
	}

	$first_price = ( ! empty( $items ) ) ? (string) $items[0]->price : '0.00';

	ob_start();
	?>
	<div class="wp-owasp-a04">
		<h3>Nordwind Quick Checkout</h3>
		<?php echo $feedback; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
		<form method="post" action="">
			<p>
				<label for="nw-item-id">Gear:</label>
				<select id="nw-item-id" name="item_id">
					<?php foreach ( $items as $item ) : ?>
						<option value="<?php echo esc_attr( (string) $item->id ); ?>">
							<?php echo esc_html( $item->name . ' ($' . $item->price . ')' ); ?>
						</option>
					<?php endforeach; ?>
				</select>
			</p>
			<p>
				<label for="nw-qty">Quantity:</label>
				<input type="number" id="nw-qty" name="qty" value="1" />
			</p>
			<input type="hidden" name="price" value="<?php echo esc_attr( $first_price ); ?>" />
			<button type="submit" name="nw_checkout_submit" value="1">Proceed to OTP</button>
		</form>
		<hr />
		<form method="post" action="">
			<label for="nw-otp">4-Digit OTP:</label>
			<input type="text" id="nw-otp" name="otp" maxlength="4" />
			<button type="submit" name="nw_otp_submit" value="1">Confirm Order</button>
		</form>
	</div>
	<?php
	return (string) ob_get_clean();
}
