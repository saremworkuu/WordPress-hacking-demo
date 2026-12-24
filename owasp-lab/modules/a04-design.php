<?php
/**
 * A04:2021 - Insecure Design (Client-Supplied Price/Quantity & Unlimited OTP Brute Force).
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_shortcode( 'lab_checkout', 'lab_a04_checkout_shortcode' );

/**
 * Return a per-user/guest key for storing pending A04 checkout/OTP state.
 */
function lab_a04_state_key(): string {
	$uid = get_current_user_id();
	if ( $uid > 0 ) {
		return 'lab_a04_order_u_' . $uid;
	}

	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : 'anon';
	return 'lab_a04_order_g_' . md5( $ip );
}

/**
 * Shortcode [lab_checkout] implementing a mini shop checkout and OTP confirmation step.
 */
function lab_a04_checkout_shortcode(): string {
	global $wpdb;

	$items_table = $wpdb->prefix . 'lab_items';
	$items       = $wpdb->get_results( "SELECT id, name, price FROM {$items_table} ORDER BY id ASC" );
	$state_key   = lab_a04_state_key();
	$feedback    = '';

	// Step 1: Handle checkout submission.
	if ( isset( $_POST['lab_checkout_submit'] ) ) {
		$item_id = isset( $_POST['item_id'] ) ? absint( $_POST['item_id'] ) : 0;

		if ( lab_secure() ) {
			// FIX: Look up item price server-side, validate positive integer quantity, and store OTP with 5-minute expiry and 0 attempts.
			$server_item = $wpdb->get_row(
				$wpdb->prepare( "SELECT id, name, price FROM {$items_table} WHERE id = %d", $item_id )
			);
			$qty = isset( $_POST['qty'] ) ? (int) $_POST['qty'] : 0;

			if ( ! $server_item ) {
				$feedback = '<p class="lab-error">Invalid item selected.</p>';
			} elseif ( $qty < 1 ) {
				$feedback = '<p class="lab-error">Quantity must be at least 1.</p>';
			} else {
				$total = (float) $server_item->price * $qty;
				$otp   = str_pad( (string) random_int( 0, 9999 ), 4, '0', STR_PAD_LEFT );

				set_transient(
					$state_key,
					array(
						'item_name'  => $server_item->name,
						'qty'        => $qty,
						'total'      => $total,
						'otp'        => $otp,
						'attempts'   => 0,
						'expires_at' => time() + ( 5 * MINUTE_IN_SECONDS ),
					),
					5 * MINUTE_IN_SECONDS
				);

				$feedback = sprintf(
					'<p>Order pending: %s x %d — Total: <strong>$%s</strong>. Enter your 4-digit OTP to confirm (expires in 5 minutes, max 5 attempts).</p>',
					esc_html( $server_item->name ),
					$qty,
					esc_html( number_format( $total, 2 ) )
				);
			}
		} else {
			// VULNERABLE: Trusts client-supplied price and quantity (allowing negative quantities/tampered prices) and sets a 4-digit OTP with no expiry or attempt limit.
			$client_price = isset( $_POST['price'] ) ? (float) wp_unslash( $_POST['price'] ) : 0.0;
			$client_qty   = isset( $_POST['qty'] ) ? (int) wp_unslash( $_POST['qty'] ) : 0;
			$total        = $client_price * $client_qty;
			$otp          = str_pad( (string) wp_rand( 0, 9999 ), 4, '0', STR_PAD_LEFT );

			update_option(
				$state_key,
				array(
					'item_id' => $item_id,
					'qty'     => $client_qty,
					'total'   => $total,
					'otp'     => $otp,
				),
				false
			);

			$feedback = sprintf(
				'<p>Order pending (Item #%d x %d) — Total: <strong>$%s</strong>. Enter your 4-digit OTP to confirm.</p>',
				$item_id,
				$client_qty,
				esc_html( number_format( $total, 2 ) )
			);
		}
	}

	// Step 2: Handle OTP confirmation.
	if ( isset( $_POST['lab_otp_submit'] ) ) {
		$submitted_otp = isset( $_POST['otp'] ) ? sanitize_text_field( wp_unslash( $_POST['otp'] ) ) : '';

		if ( lab_secure() ) {
			// FIX: Enforce OTP expiry and lock out after 5 failed verification attempts.
			$pending = get_transient( $state_key );
			if ( ! is_array( $pending ) ) {
				$feedback = '<p class="lab-error">No pending order or OTP expired.</p>';
			} elseif ( time() > (int) $pending['expires_at'] ) {
				delete_transient( $state_key );
				$feedback = '<p class="lab-error">OTP expired. Please start checkout again.</p>';
			} elseif ( (int) $pending['attempts'] >= 5 ) {
				$feedback = '<p class="lab-error">Too many failed OTP attempts. Order locked.</p>';
			} elseif ( hash_equals( (string) $pending['otp'], $submitted_otp ) ) {
				delete_transient( $state_key );
				$feedback = sprintf(
					'<p class="lab-success">Order confirmed! Total charged: <strong>$%s</strong>.</p>',
					esc_html( number_format( (float) $pending['total'], 2 ) )
				);
			} else {
				$pending['attempts'] = (int) $pending['attempts'] + 1;
				$remaining           = max( 1, (int) $pending['expires_at'] - time() );
				set_transient( $state_key, $pending, $remaining );
				$feedback = sprintf(
					'<p class="lab-error">Invalid OTP (%d/5 attempts used).</p>',
					(int) $pending['attempts']
				);
			}
		} else {
			// VULNERABLE: Unlimited OTP attempts, no expiry, and awards flag if tampered total is <= 0.
			$pending = get_option( $state_key );
			if ( ! is_array( $pending ) ) {
				$feedback = '<p class="lab-error">No pending order found.</p>';
			} elseif ( (string) $pending['otp'] === $submitted_otp ) {
				$total = (float) $pending['total'];
				delete_option( $state_key );

				$feedback = sprintf(
					'<p class="lab-success">Order confirmed! Total charged: <strong>$%s</strong>.</p>',
					esc_html( number_format( $total, 2 ) )
				);

				if ( $total <= 0 ) {
					$feedback .= '<p><strong>Flag:</strong> <code>' . esc_html( lab_flag( 'a04' ) ) . '</code></p>';
				}
			} else {
				$feedback = '<p class="lab-error">Invalid OTP. Try again.</p>';
			}
		}
	}

	$first_price = ( ! empty( $items ) ) ? (string) $items[0]->price : '0.00';

	ob_start();
	?>
	<div class="owasp-lab-checkout">
		<h3>Lab Mini Shop Checkout</h3>
		<?php echo $feedback; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>

		<form method="post" action="">
			<p>
				<label for="lab-item-id">Item:</label>
				<select id="lab-item-id" name="item_id">
					<?php foreach ( $items as $item ) : ?>
						<option value="<?php echo esc_attr( (string) $item->id ); ?>">
							<?php echo esc_html( $item->name . ' ($' . $item->price . ')' ); ?>
						</option>
					<?php endforeach; ?>
				</select>
			</p>
			<p>
				<label for="lab-qty">Quantity:</label>
				<input type="number" id="lab-qty" name="qty" value="1" />
			</p>
			<input type="hidden" name="price" value="<?php echo esc_attr( $first_price ); ?>" />
			<button type="submit" name="lab_checkout_submit" value="1">Proceed to OTP</button>
		</form>

		<hr />

		<form method="post" action="">
			<p>
				<label for="lab-otp">4-Digit OTP:</label>
				<input type="text" id="lab-otp" name="otp" maxlength="4" />
				<button type="submit" name="lab_otp_submit" value="1">Confirm Order</button>
			</p>
		</form>
	</div>
	<?php
	return (string) ob_get_clean();
}
