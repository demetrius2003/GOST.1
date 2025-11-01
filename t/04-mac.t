use strict;
use warnings;
use Test::More;
use Crypt::Gost28147;

my $key = pack('H*','00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff');
my $data = pack('H*','112233445566778899aabbccddeeff00');

my $g = Crypt::Gost28147->new(key=>$key);
my $mac = $g->mac($data);

ok(length($mac)==4, 'MAC length is 4 bytes');
like(unpack('H*',$mac), qr/^[0-9a-f]{8}$/i, 'MAC hex format plausible');

done_testing();


