use strict;
use warnings;
use Test::More;
use Crypt::Gost28147;

my $key = pack('H*','ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
my $iv  = pack('H*','1234567890abcdef');
my $pt  = pack('H*','1122334455667788');

my $g = Crypt::Gost28147->new(key=>$key, sbox=>'default');

my $ct = $g->encrypt($pt, { mode=>'ecb' });
my $rt = $g->decrypt($ct, { mode=>'ecb' });
is($rt, $pt, 'ECB roundtrip');

my $ct2 = $g->encrypt($pt, { mode=>'cbc', iv=>$iv });
my $rt2 = $g->decrypt($ct2, { mode=>'cbc', iv=>$iv });
is($rt2, $pt, 'CBC roundtrip');

done_testing();


