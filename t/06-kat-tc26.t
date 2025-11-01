use strict;
use warnings;
use Test::More;

use Crypt::Gost28147::BlockCipher;

my $key_hex = 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
my $key = pack('H*', $key_hex);
my $ks  = Crypt::Gost28147::BlockCipher->make_key_schedule($key);

my @cases = (
  ['92def06b3c130a59','2b073f0494f372a0'],
  ['db54c704f8189d20','de70e715d3556e48'],
  ['4a98fb2e67a8024c','11d8d9e9eacfbc1e'],
  ['8912409b17b57e41','7c68260996c67efb'],
);

plan tests => scalar @cases;

for my $c (@cases) {
  my ($pt_hex,$ct_hex) = @$c;
  my ($a1,$a0) = unpack('NN', pack('H*',$pt_hex));
  my ($y1,$y0) = Crypt::Gost28147::BlockCipher->encrypt_block($a1,$a0,$ks,'tc26');
  my $got = unpack('H*', pack('NN',$y1,$y0));
  is($got, lc $ct_hex, "TC26 KAT $pt_hex");
}


