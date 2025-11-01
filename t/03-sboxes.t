use strict;
use warnings;
use Test::More;
use Crypt::Gost28147;

my $key = pack('H*','ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
my $iv  = pack('H*','1234567890abcdef');
my $pt  = pack('H*','1122334455667788');

my $g_def = Crypt::Gost28147->new(key=>$key, sbox=>'default');
my $g_cp  = Crypt::Gost28147->new(key=>$key, sbox=>'cryptopro');
my $g_tc  = Crypt::Gost28147->new(key=>$key, sbox=>'tc26');

my $ct_def = $g_def->encrypt($pt, { mode=>'cbc', iv=>$iv });
my $ct_cp  = $g_cp->encrypt($pt, { mode=>'cbc', iv=>$iv });
my $ct_tc  = $g_tc->encrypt($pt, { mode=>'cbc', iv=>$iv });

ok($ct_def ne $ct_cp || $ct_def ne $ct_tc, 'Different S-Boxes likely produce different ciphertexts');

is($g_def->decrypt($ct_def, { mode=>'cbc', iv=>$iv }), $pt, 'CBC roundtrip default');
is($g_cp->decrypt($ct_cp, { mode=>'cbc', iv=>$iv }), $pt, 'CBC roundtrip cryptopro');
is($g_tc->decrypt($ct_tc, { mode=>'cbc', iv=>$iv }), $pt, 'CBC roundtrip tc26');

done_testing();


